"""Piggo SPA login and authenticated idle unlock, using synthetic credentials."""

import hashlib
import hmac
import json
from unittest.mock import Mock

import pytest

from app.config import Settings
from app.models import SiteLoginRequest
from app.site_login import piggo
from app.site_login.piggo import PiggoLoginAdapter
from app.site_login.piggo_srp import PiggoSrpProof, piggo_srp_proof, verify_piggo_srp_m2
from app.site_login.service import SiteLoginService

_USER = {"id": 42, "username": "fixture-user", "enabled": True}
_TOKEN = "fixture-bearer-token"
_SIGN = "b" * 64
_PROOF = PiggoSrpProof("a" * 512, "c" * 64, "d" * 64)
_CHALLENGE = {"ticket": "fixture-ticket", "i": "fixture-user", "s": "01" * 16, "B": "02" * 256}
_LOGIN = {"token": _TOKEN, "user": _USER, "m2": _PROOF.expected_m2_hex}


def _ok(data):
    return 200, {"code": 0, "data": data, "msg": "ok"}


def _success():
    return [_ok({"srp": True, "captcha": False}), _ok(_CHALLENGE), _ok(_LOGIN), _ok({"sign": _SIGN}), _ok({"user": _USER})]


class _Page:
    def __init__(self, responses, *, final_url="https://piggo.me/login"):
        self.url = final_url
        self.responses = list(responses)
        self.calls = []
        self.saved = []
        self.goto = Mock()
        self.wait_for_function = Mock()
        self.set_default_timeout = Mock()
        self.on_response = None

    def evaluate(self, script, arguments):
        if script == piggo._PAGE_METADATA:
            return {"visitorId": "e" * 32, "userAgent": "fixture-agent", "language": "zh-CN"}
        if script == piggo._STORE_SESSION:
            self.saved.append(arguments)
            return True
        assert script == piggo._API_REQUEST
        self.calls.append(arguments)
        status, payload = self.responses.pop(0)
        if self.on_response:
            self.on_response(arguments)
        return {"status": status, "body": json.dumps(payload), "truncated": False}


def _request(**credentials):
    return SiteLoginRequest(request_id="piggo-fixture", site_key="piggo", account_id=1,
        site_url="https://piggo.me/", timeout_seconds=30,
        credentials={"username": "fixture-user", "password": "fixture-password", **credentials})


def _adapter(responses, **kwargs):
    page = _Page(responses, **kwargs)
    context = Mock()
    context.new_page.return_value = page
    guard = Mock()
    adapter = PiggoLoginAdapter(Settings(), guard, context_factory=lambda **_: context)
    return adapter, page, context, guard


@pytest.fixture(autouse=True)
def _mock_proof(monkeypatch):
    proof = Mock(return_value=_PROOF)
    monkeypatch.setattr(piggo, "piggo_srp_proof", proof)
    return proof


def test_registered_adapter_uses_srp_and_confirms_account_before_saving(_mock_proof):
    adapter, page, context, guard = _adapter(_success())
    result = adapter.login(_request())
    assert result.success is True
    assert result.credential.bearer_token == _TOKEN
    assert result.credential.cookie == ""
    assert result.credential.headers["Authorization"] == f"Bearer {_TOKEN}"
    assert result.credential.headers["User-Agent"] == "fixture-agent"
    assert [call["path"] for call in page.calls] == [
        "/v1/web/auth/guest-config", "/v1/web/auth/srp/challenge", "/v1/web/auth/srp/login",
        "/v1/web/auth/sign", "/v1/web/me"]
    assert page.calls[1]["body"] == {"username": "fixture-user"}
    assert page.calls[2]["body"] == {"ticket": "fixture-ticket", "a": _PROOF.a_hex, "m1": _PROOF.m1_hex}
    assert all("fixture-password" not in json.dumps(call) for call in page.calls)
    assert len(page.saved) == 1
    assert {key: page.saved[0][key] for key in ("origin", "token", "user")} == {"origin": "https://piggo.me", "token": _TOKEN, "user": _USER}
    assert page.saved[0]["deadlineMs"] > 0
    context.close.assert_called_once()
    context.cookies.assert_not_called()
    assert any(adapter.supports("piggo") for adapter in SiteLoginService(Settings())._adapters)
    _mock_proof.assert_called_once_with("fixture-user", _CHALLENGE["s"], _CHALLENGE["B"], "fixture-password")
    me = page.calls[-1]
    headers = me["headers"]
    assert headers["visitorId"] == "e" * 32
    expected = hmac.new(_SIGN.encode("ascii"), f"GET\nv1/web/me\n{headers['ts']}\n{headers['X-Spa-Nonce']}".encode(), hashlib.sha256).hexdigest()
    assert headers["X-Spa-Hmac"] == expected


def test_plain_password_login_requires_explicit_srp_false():
    adapter, page, _, _ = _adapter([_ok({"srp": False}), _ok(_LOGIN), _ok({"sign": _SIGN}), _ok({"user": _USER})])
    assert adapter.login(_request()).success is True
    assert page.calls[1]["path"] == "/v1/web/login"
    assert page.calls[1]["body"] == {"username": "fixture-user", "password": "fixture-password"}


@pytest.mark.parametrize("config,message", [({}, "登录协议"), ({"srp": "true"}, "登录协议"), ({"srp": True, "captcha": True}, "验证码"), ({"srp": True, "need_2fa": True}, "二次验证")])
def test_unknown_or_interactive_protocol_never_submits_password(config, message):
    adapter, page, _, _ = _adapter([_ok(config)])
    result = adapter.login(_request())
    assert result.success is False and message in result.message
    assert len(page.calls) == 1 and not page.saved


@pytest.mark.parametrize("login,message", [
    ({**_LOGIN, "m2": "0" * 64}, "证据校验失败"),
    ({**_LOGIN, "user": {**_USER, "enabled": False}}, "账号复核"),
    ({**_LOGIN, "user": {**_USER, "username": "someone-else"}}, "账号复核"),
    ({**_LOGIN, "token": "token with whitespace"}, "Bearer Token"),
    ({**_LOGIN, "two_factor_required": True}, "二次验证"),
])
def test_login_failures_do_not_save_or_downgrade(login, message):
    responses = _success()
    responses[2] = _ok(login)
    adapter, page, _, _ = _adapter(responses)
    result = adapter.login(_request())
    assert result.success is False and message in result.message
    assert not page.saved and len(page.calls) == 3


@pytest.mark.parametrize("user", [{**_USER, "id": 99}, {**_USER, "id": True}, {**_USER, "enabled": False}, {**_USER, "username": "someone-else"}])
def test_me_must_confirm_the_same_enabled_account(user):
    responses = _success()
    responses[-1] = _ok({"user": user})
    adapter, page, _, _ = _adapter(responses)
    assert adapter.login(_request()).success is False
    assert not page.saved


@pytest.mark.parametrize("locked", [(401, {"code": 401, "data": {"code": "idle_locked"}, "msg": "locked"}), (423, {"code": "idle_locked", "data": {}, "msg": "locked"})])
def test_explicit_idle_lock_unlocks_once_with_srp_and_replays_verified_me(locked):
    responses = _success()[:-1] + [locked, _ok(_CHALLENGE), _ok({"m2": _PROOF.expected_m2_hex}), _ok({"user": _USER})]
    adapter, page, _, _ = _adapter(responses)
    result = adapter.login(_request())
    assert result.success is True
    assert [call["path"] for call in page.calls][-4:] == ["/v1/web/me", "/v1/web/me/lab-unlock/srp/challenge", "/v1/web/me/lab-unlock/srp", "/v1/web/me"]
    challenge, proof, replay = page.calls[-3:]
    assert challenge["method"] == "POST" and challenge["body"] is None
    assert proof["body"] == {"ticket": "fixture-ticket", "a": _PROOF.a_hex, "m1": _PROOF.m1_hex}
    assert all(call["headers"]["Authorization"] == f"Bearer {_TOKEN}" for call in [challenge, proof, replay])
    assert all("X-Spa-Hmac" not in call["headers"] for call in [challenge, proof])
    assert "X-Spa-Hmac" in replay["headers"]
    assert all("fixture-password" not in json.dumps(call) for call in page.calls)


def test_repeated_idle_lock_is_not_an_unbounded_password_retry():
    locked = (401, {"code": 401, "data": {"code": "idle_locked"}, "msg": "locked"})
    adapter, page, _, _ = _adapter(_success()[:-1] + [locked, _ok(_CHALLENGE), _ok({"m2": _PROOF.expected_m2_hex}), locked])
    result = adapter.login(_request())
    assert result.success is False and "空闲锁定" in result.message
    assert len(page.calls) == 8 and not page.saved


def test_signing_key_bootstrap_can_unlock_without_a_signing_key():
    locked = (401, {"code": "idle_locked", "data": {}, "msg": "locked"})
    responses = _success()[:3] + [locked, _ok(_CHALLENGE), _ok({"m2": _PROOF.expected_m2_hex}), _ok({"sign": _SIGN}), _ok({"user": _USER})]
    adapter, page, _, _ = _adapter(responses)
    assert adapter.login(_request()).success is True
    assert [call["path"] for call in page.calls][3:7] == ["/v1/web/auth/sign", "/v1/web/me/lab-unlock/srp/challenge", "/v1/web/me/lab-unlock/srp", "/v1/web/auth/sign"]
    assert all("X-Spa-Hmac" not in call["headers"] for call in page.calls[3:7])


def test_unlock_proof_must_be_verified_before_replay():
    locked = (401, {"code": 401, "data": {"code": "idle_locked"}, "msg": "locked"})
    adapter, page, _, _ = _adapter(_success()[:-1] + [locked, _ok(_CHALLENGE), _ok({"m2": "0" * 64})])
    result = adapter.login(_request())
    assert result.success is False and "解锁 SRP 服务器证据校验失败" in result.message
    assert len(page.calls) == 7 and not page.saved


@pytest.mark.parametrize("identity", [None, "", "another-owner", 42])
def test_unlock_rejects_missing_or_mismatched_challenge_identity_before_password_proof(identity, _mock_proof):
    locked = (401, {"code": 401, "data": {"code": "idle_locked"}, "msg": "locked"})
    adapter, page, _, _ = _adapter(_success()[:-1] + [locked, _ok({**_CHALLENGE, "i": identity})])
    result = adapter.login(_request())
    assert result.success is False and "挑战账号复核失败" in result.message
    # The only proof generated belongs to the initial login, before the lock.
    assert _mock_proof.call_count == 1
    assert len(page.calls) == 6 and not page.saved


def test_unlock_challenge_accepts_normalized_case_insensitive_username():
    locked = (401, {"code": "idle_locked", "data": {}, "msg": "locked"})
    adapter, _, _, _ = _adapter(_success()[:-1] + [locked, _ok({**_CHALLENGE, "i": "ＦＩＸＴＵＲＥ-USER"}), _ok({"m2": _PROOF.expected_m2_hex}), _ok({"user": _USER})])
    assert adapter.login(_request()).success is True


@pytest.mark.parametrize("status", [401, 403, 423, 429])
def test_generic_http_failure_is_not_an_idle_unlock_or_password_retry(status):
    adapter, page, _, _ = _adapter(_success()[:-1] + [(status, {"code": status, "data": {}, "msg": "fixture-password"})])
    result = adapter.login(_request())
    assert result.success is False and "fixture-password" not in result.message
    assert len(page.calls) == 5 and not page.saved


def test_total_deadline_prevents_late_response_from_saving(monkeypatch):
    now = [100.0]
    monkeypatch.setattr(piggo.time, "monotonic", lambda: now[0])
    adapter, page, context, _ = _adapter(_success())
    def expire(call):
        if call["path"] == "/v1/web/me": now[0] = 131.0
    page.on_response = expire
    result = adapter.login(_request())
    assert result.success is False and "总等待时间" in result.message
    assert not page.saved
    context.close.assert_called_once()


def test_challenge_wait_failure_never_submits_credentials():
    adapter, page, context, _ = _adapter([])
    page.wait_for_function.side_effect = TimeoutError("secret browser detail")
    result = adapter.login(_request())
    assert result.success is False and "页面初始化未完成" in result.message
    assert not page.calls and not page.saved
    context.close.assert_called_once()


@pytest.mark.parametrize("url", ["http://piggo.me/", "https://piggo.me.evil.example/", "https://api.piggo.me/", "https://piggo.me:8443/", "https://user:password@piggo.me/"])
def test_rejects_unobserved_origins(url):
    with pytest.raises(ValueError): PiggoLoginAdapter._build_origin(url)


def test_page_redirect_off_site_is_rejected_before_credential_requests():
    adapter, page, _, _ = _adapter([], final_url="https://evil.example/")
    assert adapter.login(_request()).success is False
    assert not page.calls


def test_guard_checks_dns_for_every_native_request():
    adapter, _, context, guard = _adapter(_success())
    assert adapter.login(_request()).success is True
    handler = context.route.call_args.args[1]
    route = Mock()
    route.request.url = "https://piggo.me/v1/web/me"
    handler(route)
    guard.ensure_allowed.assert_called_with(route.request.url)
    route.continue_.assert_called_once()
    route.request.url = "http://127.0.0.1/"
    handler(route)
    route.abort.assert_called_once()
    cloudflare_route = Mock()
    cloudflare_route.request.url = "https://challenges.cloudflare.com/turnstile/v0/api.js"
    handler(cloudflare_route)
    guard.ensure_allowed.assert_called_with(cloudflare_route.request.url)
    cloudflare_route.continue_.assert_called_once()


def test_srp_matches_independent_synthetic_vector():
    server_public = "326211a102932d5d235cbf5d53f5df33f05b7ba965a3c34533ba1f71c943f85e9e380b89e2b55d1f2d52aa609663e07432137b10eb4aba5794ac5c1f737cc6cc1f609cf64c03458059feed9f20634d604f2e1fca0ba95016777e15df8b7530a105ccd24308c82d1838cf10b5a14209f9c0fd1016017b577e129460cc8808807f9bfb8fd4f86ad8ab1caf532f953e75f4e9c1a4706e1c7720129161f168fe6a9af75df89da9e1a3c18e9ab906885ee3ffdba43a9a1eb65d61a4fa456527fe35fd2b7556114b6231ea72da9079cfd0c7a4be8e660338e1dfe1637ea6c431c42357c39dbd6c5dcb82e35e073ca63fabde07a829899cb7575a697e9ffad993d1148a"
    proof = piggo_srp_proof("fixture", "0102030405060708090a0b0c0d0e0f10", server_public, "synthetic-password", private_bytes=bytes.fromhex("202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"))
    assert proof.m1_hex == "cec6ac99a9f5e047db01075213b96b440bad4696e3347cb4fe30f4b8a03fbb3c"
    assert proof.expected_m2_hex == "701c77d2f3150031c17e5a40cfa675b900effe1fb559c23b6df573d6bf661d49"
    assert verify_piggo_srp_m2(proof.expected_m2_hex, proof.expected_m2_hex.upper())
    assert not verify_piggo_srp_m2(proof.expected_m2_hex, "wrong")


@pytest.mark.parametrize("salt,public,private", [("bad", "02", b"x" * 32), ("01" * 16, "00", b"x" * 32), ("01" * 16, "02", b"\0" * 32)])
def test_srp_rejects_invalid_public_inputs(salt, public, private):
    with pytest.raises(ValueError): piggo_srp_proof("fixture", salt, public, "password", private_bytes=private)
