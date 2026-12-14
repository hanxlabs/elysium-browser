"""站点登录适配器测试。"""

import json
from unittest.mock import Mock

import pytest

from app.config import Settings
from app.models import SiteLoginRequest
from app.site_login.btschool import BtschoolLoginAdapter
from app.site_login.chdbits import DEFINITION as CHDBITS_DEFINITION
from app.site_login.chdbits import ChdbitsLoginAdapter
from app.site_login.crabpt import CrabptLoginAdapter
from app.site_login.ourbits import DEFINITION as OURBITS_DEFINITION
from app.site_login.ourbits import OurbitsLoginAdapter
from app.site_login.ptcafe import PtCafeLoginAdapter
from app.site_login.pter import PterLoginAdapter
from app.site_login.pttime import DEFINITION as PTTIME_DEFINITION
from app.site_login.pttime import PttimeLoginAdapter
from app.site_login.kufei import DEFINITION as KUFEI_DEFINITION
from app.site_login.hhanclub import DEFINITION as HHANCLUB_DEFINITION
from app.site_login.ptlgs import DEFINITION as PTLGS_DEFINITION
from app.site_login.ptlgs import PtlgsLoginAdapter
from app.site_login.ptfans import DEFINITION as PTFANS_DEFINITION
from app.site_login.hdtime import DEFINITION as HDTIME_DEFINITION
from app.site_login.hdarea import DEFINITION as HDAREA_DEFINITION
from app.site_login.tjupt import DEFINITION as TJUPT_DEFINITION
from app.site_login.tlfbits import DEFINITION as TLFBITS_DEFINITION
from app.site_login.kelu import DEFINITION as KELU_DEFINITION
from app.site_login.kelu import KeluLoginAdapter
from app.site_login.longpt import DEFINITION as LONGPT_DEFINITION
from app.site_login.hhanclub import HhanclubLoginAdapter
from app.site_login.service import SiteLoginService
from app.site_login.soulvoice import DEFINITION as SOULVOICE_DEFINITION
from app.site_login.sunnypt import SunnyPtLoginAdapter
from app.site_login.vclib import DEFINITION as VCLIB_DEFINITION
from app.site_login.vclib import VclibLoginAdapter
from app.site_login.xdy import DEFINITION as XDY_DEFINITION
from app.site_login.zhuque import ZhuqueLoginAdapter
from app.totp import generate_totp


class _AllowAllGuard:
    """测试用出站地址保护替身。"""

    def ensure_allowed(self, _: str) -> None:
        """允许测试构造的公网地址。"""


class _FakePage:
    """按顺序返回页面脚本结果。"""

    def __init__(self, results: list[dict]):
        self.results = results
        self.evaluate_calls = 0

    def set_default_timeout(self, _: int) -> None:
        """记录超时不需要额外行为。"""

    def goto(self, *_: object, **__: object) -> None:
        """模拟登录页导航。"""

    def evaluate(self, *_: object) -> dict:
        """返回下一条预设脚本结果。"""
        result = self.results[self.evaluate_calls]
        self.evaluate_calls += 1
        return result


class _FakeContext:
    """提供 SunnyPT 适配器所需的最小浏览器上下文。"""

    def __init__(self, page: _FakePage):
        self.page = page
        self.closed = False

    def route(self, *_: object) -> None:
        """忽略测试中的路由注册。"""

    def new_page(self) -> _FakePage:
        """返回共享测试页面。"""
        return self.page

    def close(self) -> None:
        """记录上下文已关闭。"""
        self.closed = True


def _request(password: str = "secret") -> SiteLoginRequest:
    """构造不包含真实凭据的 SunnyPT 登录请求。"""
    return SiteLoginRequest(
        request_id="request-1",
        site_key="sunnypt",
        account_id=1,
        site_url="https://sunnypt.top",
        credentials={"username": "tester", "password": password},
    )


def test_sunnypt_login_runs_three_stage_flow_once():
    """SunnyPT 登录应只执行一次三阶段浏览器流程并返回会话 Token。"""
    page = _FakePage(
        [
            {"status": 200, "body": json.dumps({"code": 0, "data": {"token": "first-token"}})},
            {"status": 200, "body": json.dumps({"data": True})},
            {"status": 200, "body": json.dumps({"data": {"accessToken": "final-token"}})},
        ],
    )
    context = _FakeContext(page)
    adapter = SunnyPtLoginAdapter(
        Settings(),
        _AllowAllGuard(),
        context_factory=lambda **_: context,
    )

    result = adapter.login(_request())

    assert result.success is True
    assert result.credential is not None
    assert result.credential.bearer_token == "final-token"
    assert page.evaluate_calls == 3
    assert context.closed is True


def test_sunnypt_login_failure_does_not_retry():
    """SunnyPT 登录接口失败后不得重复提交账号密码。"""
    page = _FakePage(
        [{"status": 401, "body": json.dumps({"code": 1, "msg": "invalid credentials"})}],
    )
    context = _FakeContext(page)
    adapter = SunnyPtLoginAdapter(
        Settings(),
        _AllowAllGuard(),
        context_factory=lambda **_: context,
    )

    result = adapter.login(_request())

    assert result.success is False
    assert page.evaluate_calls == 1
    assert context.closed is True


class _ZhuqueFakePage(_FakePage):
    """记录朱雀页面 API 调用参数。"""

    url = "https://zhuque.in/entry/login"

    def __init__(self, result: dict):
        super().__init__([result])
        self.arguments: dict | None = None

    def evaluate(self, _: str, arguments: dict) -> dict:
        self.arguments = arguments
        return super().evaluate()


class _ZhuqueFakeContext(_FakeContext):
    def cookies(self, _: str) -> list[dict]:
        return [{"name": "session", "value": "fixture-session", "domain": "zhuque.in"}]


def test_zhuque_login_uses_first_party_api_and_returns_cookie(monkeypatch):
    """朱雀应提交指定 JSON API、携带六位2FA，并返回 Cookie 和 CSRF。"""
    page = _ZhuqueFakePage({
        "status": 200,
        "body": json.dumps({"status": 200, "code": "LOGIN_SUCCESS"}),
        "csrfToken": "fixture-csrf",
        "userAgent": "fixture-agent",
        "language": "zh-CN",
    })
    context = _ZhuqueFakeContext(page)
    adapter = ZhuqueLoginAdapter(
        Settings(),
        _AllowAllGuard(),
        context_factory=lambda **_: context,
    )
    monkeypatch.setattr("app.site_login.zhuque.generate_totp", lambda *_args, **_kwargs: "123456")
    request = SiteLoginRequest(
        request_id="request-zhuque",
        site_key="zhuque",
        account_id=1,
        site_url="https://zhuque.in",
        credentials={
            "username": "tester",
            "password": "secret",
            "twoFactorSecret": "fixture-secret",
        },
    )

    result = adapter.login(request)

    assert result.success is True
    assert page.arguments == {
        "apiPath": "/api/user/login",
        "username": "tester",
        "password": "secret",
        "code": "123456",
    }
    assert result.credential is not None
    assert result.credential.cookie == "session=fixture-session"
    assert result.credential.headers["x-csrf-token"] == "fixture-csrf"
    assert context.closed is True


def test_zhuque_adapter_registration_and_url_guard():
    """朱雀适配器应注册，并拒绝非本站 HTTPS 地址。"""
    service = SiteLoginService(Settings())
    assert any(adapter.supports("zhuque") for adapter in service._adapters)
    assert ZhuqueLoginAdapter._build_origin("https://zhuque.in/entry/login") == "https://zhuque.in"
    for url in ("http://zhuque.in/", "https://zhuque.in.evil.example/", "https://user:password@zhuque.in/"):
        with pytest.raises(ValueError):
            ZhuqueLoginAdapter._build_origin(url)


def test_login_service_rejects_unregistered_site():
    """未注册站点不得落入通用登录实现。"""
    service = SiteLoginService(Settings(), adapters=[])

    try:
        service.login(
            SiteLoginRequest(
                request_id="request-2",
                site_key="unknown",
                account_id=1,
                site_url="https://example.com",
                credentials={},
            ),
        )
    except ValueError as error:
        assert "未配置自动登录适配器" in str(error)
    else:
        raise AssertionError("未注册站点应拒绝登录")


def test_vclib_adapter_is_registered_with_expected_login_protocol():
    """VC-Lib 应注册 OCR、2FA 和 challenge 登录所需的准确页面协议。"""
    service = SiteLoginService(Settings())

    assert any(adapter.supports("vclib") for adapter in service._adapters)
    assert VCLIB_DEFINITION.hosts == ("pt.vclib.online",)
    assert VCLIB_DEFINITION.host_suffixes == ("vclib.online",)
    assert VCLIB_DEFINITION.form_selector == "#login-form"
    assert VCLIB_DEFINITION.submit_selector == "#submit-btn"
    assert VCLIB_DEFINITION.image_captcha is True
    assert VCLIB_DEFINITION.challenge is True
    assert VCLIB_DEFINITION.two_factor_field == "two_step_code"


def test_xdy_adapter_is_registered_with_expected_login_protocol():
    """修道院应使用图片验证码、可选 2FA 与脚本提交按钮。"""
    service = SiteLoginService(Settings())

    assert any(adapter.supports("xdy") for adapter in service._adapters)
    assert XDY_DEFINITION.hosts == ("xdypt.vip",)
    assert XDY_DEFINITION.image_captcha is True
    assert XDY_DEFINITION.challenge is True
    assert XDY_DEFINITION.two_factor_field == "two_step_code"
    assert XDY_DEFINITION.form_selector == 'form[action$="takelogin.php"][method="post"]'
    assert XDY_DEFINITION.submit_selector == "#submit-btn"


def test_soulvoice_adapter_is_registered_with_expected_login_protocol():
    """聆音Club 应启用图片验证码、可选 2FA 与脚本提交按钮。"""
    service = SiteLoginService(Settings())

    assert any(adapter.supports("soulvoice") for adapter in service._adapters)
    assert SOULVOICE_DEFINITION.hosts == ("pt.soulvoice.club",)
    assert SOULVOICE_DEFINITION.default_host == "pt.soulvoice.club"
    assert SOULVOICE_DEFINITION.image_captcha is True
    assert SOULVOICE_DEFINITION.two_factor_field == "two_step_code"
    assert SOULVOICE_DEFINITION.form_selector == 'form[action$="takelogin.php"][method="post"]'
    assert SOULVOICE_DEFINITION.submit_selector == "#submit-btn"


def test_login_service_shares_one_ocr_recognizer_and_url_guard():
    """默认适配器不得为同一进程重复加载 OCR 模型或 DNS guard。"""
    service = SiteLoginService(Settings())
    browser_adapters = [
        adapter for adapter in service._adapters
        if hasattr(adapter, "_recognizer") and hasattr(adapter, "_url_guard")
    ]

    assert browser_adapters
    assert len({id(adapter._recognizer) for adapter in browser_adapters}) == 1
    assert len({id(adapter._url_guard) for adapter in browser_adapters}) == 1


def test_kufei_adapter_is_registered_with_expected_login_protocol():
    """库非应注册 Turnstile、可选 2FA 和真实登录表单协议。"""
    service = SiteLoginService(Settings())

    assert any(adapter.supports("kufei") for adapter in service._adapters)
    assert KUFEI_DEFINITION.hosts == ("kufei.org",)
    assert KUFEI_DEFINITION.form_selector == "#login-form"
    assert KUFEI_DEFINITION.submit_selector == "#submit-btn"
    assert KUFEI_DEFINITION.turnstile is True
    assert KUFEI_DEFINITION.two_factor_field == "two_step_code"


def test_hhanclub_adapter_is_registered_with_expected_login_protocol():
    """HHanClub 应启用图片验证码、可选 2FA 与真实提交按钮。"""
    service = SiteLoginService(Settings())

    assert any(adapter.supports("hhanclub") for adapter in service._adapters)
    assert HHANCLUB_DEFINITION.hosts == ("hhanclub.net",)
    assert HHANCLUB_DEFINITION.host_suffixes == ("hhanclub.net",)
    assert HHANCLUB_DEFINITION.image_captcha is True
    assert HHANCLUB_DEFINITION.two_factor_field == "two_step_code"
    assert HHANCLUB_DEFINITION.form_selector == 'form[action$="takelogin.php"][method="post"]'
    assert HHANCLUB_DEFINITION.submit_selector == 'input[type="submit"]'


def test_ptlgs_adapter_is_registered_with_expected_login_protocol():
    """PTLGS 应使用 NexusPHP 图片验证码和可选两步验证。"""
    service = SiteLoginService(Settings())

    assert any(adapter.supports("ptlgs") for adapter in service._adapters)
    assert PTLGS_DEFINITION.hosts == ("ptlgs.org",)
    assert PTLGS_DEFINITION.host_suffixes == ("ptlgs.org",)
    assert PTLGS_DEFINITION.image_captcha is True
    assert PTLGS_DEFINITION.two_factor_field == "two_step_code"
    assert PTLGS_DEFINITION.form_selector == 'form[action$="takelogin.php"][method="post"]'
    assert PTLGS_DEFINITION.submit_selector == 'input[type="submit"]'


def test_ptfans_adapter_uses_captcha_and_native_challenge_button():
    service = SiteLoginService(Settings())

    assert any(adapter.supports("ptfans") for adapter in service._adapters)
    assert PTFANS_DEFINITION.hosts == ("ptfans.cc", "cusat.win")
    assert PTFANS_DEFINITION.image_captcha is True
    assert PTFANS_DEFINITION.two_factor_field == "two_step_code"
    assert PTFANS_DEFINITION.form_selector == '#login-form[action$="takelogin.php"][method="post"]'
    assert PTFANS_DEFINITION.submit_selector == "#submit-btn"


def test_longpt_adapter_uses_turnstile_and_native_challenge_button():
    service = SiteLoginService(Settings())

    assert any(adapter.supports("longpt") for adapter in service._adapters)
    assert LONGPT_DEFINITION.hosts == ("longpt.org",)
    assert LONGPT_DEFINITION.turnstile is True
    assert LONGPT_DEFINITION.challenge is True
    assert LONGPT_DEFINITION.image_captcha is False
    assert LONGPT_DEFINITION.two_factor_field == "two_step_code"
    assert LONGPT_DEFINITION.submit_selector == "#submit-btn"


def test_tlfbits_adapter_uses_supplied_captcha_password_form():
    service = SiteLoginService(Settings())
    assert any(adapter.supports("tlfbits") for adapter in service._adapters)
    assert TLFBITS_DEFINITION.hosts == ("pt.eastgame.org",)
    assert TLFBITS_DEFINITION.image_captcha is True
    assert TLFBITS_DEFINITION.two_factor_field is None
    assert TLFBITS_DEFINITION.form_selector == 'form[action$="takelogin.php"][method="post"]'
    assert TLFBITS_DEFINITION.submit_selector == 'input[type="submit"][value="登录"]'


def test_kelu_adapter_uses_captcha_otp_and_site_owned_button():
    service = SiteLoginService(Settings())

    assert any(adapter.supports("kelu") for adapter in service._adapters)
    assert KELU_DEFINITION.hosts == ("our.kelu.ovh",)
    assert KELU_DEFINITION.default_host == "our.kelu.ovh"
    assert KELU_DEFINITION.image_captcha is True
    assert KELU_DEFINITION.two_factor_field == "two_step_code"
    assert KELU_DEFINITION.form_selector == '#login-form[action$="takelogin.php"][method="post"]'
    assert KELU_DEFINITION.submit_selector == "#submit-btn"


def test_kelu_login_migrates_legacy_url_and_limits_credential_hosts():
    for host in ("our.kelu.ovh", "our.kelu.one"):
        assert KeluLoginAdapter._build_origin(
            f"https://{host}/login.php", KELU_DEFINITION,
        ) == "https://our.kelu.ovh"

    for url in (
        "https://our.kelu.ovh.example/",
        "https://tracker.kelu.ovh/",
        "https://our.kelu.one:8443/",
        "http://our.kelu.ovh/",
    ):
        with pytest.raises(ValueError, match="站点地址无效"):
            KeluLoginAdapter._build_origin(url, KELU_DEFINITION)

    KeluLoginAdapter._ensure_allowed_page_url(
        "https://our.kelu.ovh/login.php", KELU_DEFINITION,
    )
    with pytest.raises(ValueError, match="登录导航离开允许域名"):
        KeluLoginAdapter._ensure_allowed_page_url(
            "https://our.kelu.one/login.php", KELU_DEFINITION,
        )
    with pytest.raises(ValueError, match="登录表单提交地址无效"):
        KeluLoginAdapter._ensure_form_action(
            "https://our.kelu.one/takelogin.php",
            "https://our.kelu.ovh/login.php",
            "https://our.kelu.ovh",
            KELU_DEFINITION,
        )


def test_hdtime_adapter_uses_supplied_login_form():
    service = SiteLoginService(Settings())

    assert any(adapter.supports("hdtime") for adapter in service._adapters)
    assert HDTIME_DEFINITION.hosts == ("hdtime.org",)
    assert HDTIME_DEFINITION.image_captcha is False
    assert HDTIME_DEFINITION.two_factor_field == "two_step_code"
    assert HDTIME_DEFINITION.form_selector == 'form[action$="takelogin.php"][method="post"]'
    assert HDTIME_DEFINITION.submit_selector == 'input[type="submit"][value="登录"]'


def test_hdarea_adapter_uses_the_password_form_without_captcha_or_otp():
    service = SiteLoginService(Settings())
    assert any(adapter.supports("hdarea") for adapter in service._adapters)
    assert HDAREA_DEFINITION.hosts == ("hdarea.club",)
    assert HDAREA_DEFINITION.image_captcha is False
    assert HDAREA_DEFINITION.two_factor_field is None
    assert HDAREA_DEFINITION.form_selector == 'form[action$="takelogin.php"][method="post"]'
    assert HDAREA_DEFINITION.submit_selector == 'input[type="submit"][value="登录"]'


def test_ourbits_adapter_registers_managed_challenge_and_limits_credential_hosts():
    service = SiteLoginService(Settings())
    assert any(adapter.supports("ourbits") for adapter in service._adapters)
    assert OURBITS_DEFINITION.cloudflare_managed is True

    for host in ("ourbits.club", "www.ourbits.club", "pt.ourhelp.club"):
        assert OurbitsLoginAdapter._build_origin(
            f"https://{host}/login.php", OURBITS_DEFINITION,
        ) == f"https://{host}"
    for url in (
        "https://ourbits.club.example/",
        "https://www.ourhelp.club/",
        "https://ourbits.club:8443/",
        "http://ourbits.club/",
    ):
        with pytest.raises(ValueError, match="站点地址无效"):
            OurbitsLoginAdapter._build_origin(url, OURBITS_DEFINITION)


@pytest.mark.parametrize("secret", ("JBSWY3DPEHPK3PXP", ""))
def test_ourbits_fills_optional_otp_in_native_login_form(monkeypatch, secret):
    context = Mock()
    page = context.new_page.return_value
    page.url = "https://www.ourbits.club/login.php"
    page.content.return_value = """
    <form method="post" action="takelogin.php">
      <input type="text" name="username">
      <input type="password" name="password">
      <input type="text" name="2fa_code" placeholder="如有设置则必填">
      <input type="submit" value="登录" class="btn">
    </form>
    """
    page.evaluate.side_effect = ("fixture-agent", "zh-CN")
    context.cookies.return_value = [
        {"name": "session", "value": "fixture-session", "domain": "www.ourbits.club"}
    ]
    form = Mock()
    form.count.return_value = 1
    form.first = form
    form.get_attribute.return_value = "takelogin.php"
    page.locator.side_effect = {OURBITS_DEFINITION.form_selector: form}.__getitem__
    inputs = {
        'input[name="username"]': Mock(),
        'input[type="password"]': Mock(),
        'input[name="2fa_code"]': Mock(),
        'input[type="submit"]': Mock(),
    }
    form.locator.side_effect = inputs.__getitem__
    submit = inputs['input[type="submit"]'].first

    def finish_login():
        page.url = "https://www.ourbits.club/index.php"
        page.content.return_value = '<a href="logout.php">退出</a>'

    submit.click.side_effect = finish_login
    generate_code = Mock(return_value="123456")
    monkeypatch.setattr("app.site_login.shared.generate_totp", generate_code)
    adapter = OurbitsLoginAdapter(
        Settings(), _AllowAllGuard(), context_factory=lambda **_: context,
    )
    result = adapter.login(SiteLoginRequest(
        request_id="ourbits-otp-test",
        site_key="ourbits",
        account_id=1,
        site_url="https://www.ourbits.club/",
        credentials={
            "username": "tester",
            "password": "fixture-password",
            "twoFactorSecret": secret,
        },
    ))

    assert result.success
    assert result.credential.cookie == "session=fixture-session"
    inputs['input[name="username"]'].fill.assert_called_once_with("tester")
    inputs['input[type="password"]'].fill.assert_called_once_with("fixture-password")
    if secret:
        generate_code.assert_called_once_with(secret, minimum_validity_seconds=5)
        inputs['input[name="2fa_code"]'].fill.assert_called_once_with("123456")
    else:
        generate_code.assert_not_called()
        inputs['input[name="2fa_code"]'].fill.assert_not_called()
    submit.click.assert_called_once()
    context.close.assert_called_once()


@pytest.mark.parametrize("field", (
    '<input name="2fa_code" value="123456">',
    '<input value="123456" name="2fa_code">',
))
def test_ourbits_otp_is_redacted_from_login_diagnostics(field):
    assert "123456" not in OurbitsLoginAdapter._redact(field, [])


def test_chdbits_adapter_is_registered_with_expected_login_protocol():
    """CHDBits 应使用图片验证码和 NexusPHP 登录表单。"""
    service = SiteLoginService(Settings())

    assert any(adapter.supports("chdbits") for adapter in service._adapters)
    assert CHDBITS_DEFINITION.hosts == ("ptchdbits.co", "chdbits.co")
    assert CHDBITS_DEFINITION.host_suffixes == ("ptchdbits.co", "chdbits.co")
    assert CHDBITS_DEFINITION.image_captcha is True
    assert CHDBITS_DEFINITION.form_selector == 'form[action$="takelogin.php"][method="post"]'
    assert CHDBITS_DEFINITION.submit_selector == 'input[type="submit"]'


@pytest.mark.parametrize(
    "url",
    (
        "https://ptchdbits.co",
        "https://www.ptchdbits.co/login.php",
        "https://chdbits.co/login.php",
    ),
)
def test_chdbits_adapter_accepts_current_and_legacy_hosts(url: str):
    assert ChdbitsLoginAdapter._build_origin(url, CHDBITS_DEFINITION).endswith(
        ("ptchdbits.co", "chdbits.co"),
    )


@pytest.mark.parametrize(
    "url",
    ("https://ptchdbits.co.evil.example", "https://notchdbits.co", "http://ptchdbits.co"),
)
def test_chdbits_adapter_rejects_lookalike_or_insecure_hosts(url: str):
    with pytest.raises(ValueError, match="站点地址无效"):
        ChdbitsLoginAdapter._build_origin(url, CHDBITS_DEFINITION)


@pytest.mark.parametrize("url", ("https://hhanclub.net", "https://www.hhanclub.net/login.php"))
def test_hhanclub_adapter_accepts_site_hosts(url: str):
    assert HhanclubLoginAdapter._build_origin(url, HHANCLUB_DEFINITION).endswith("hhanclub.net")


@pytest.mark.parametrize("url", ("https://hhanclub.net.evil.example", "http://hhanclub.net"))
def test_hhanclub_adapter_rejects_lookalike_or_insecure_hosts(url: str):
    with pytest.raises(ValueError, match="站点地址无效"):
        HhanclubLoginAdapter._build_origin(url, HHANCLUB_DEFINITION)


def test_vclib_adapter_rejects_non_vclib_target():
    """VC-Lib 账号、密码及2FA密钥不得发送到第三方域名。"""
    adapter = VclibLoginAdapter(
        Settings(),
        _AllowAllGuard(),
        recognizer=lambda _: "abcd",
        context_factory=lambda **_: None,
    )

    with pytest.raises(ValueError, match="站点地址无效"):
        adapter.login(
            SiteLoginRequest(
                request_id="request-vclib",
                site_key="vclib",
                account_id=1,
                site_url="https://example.com",
                credentials={
                    "username": "tester",
                    "password": "secret",
                    "twoFactorSecret": "JBSWY3DPEHPK3PXP",
                },
            ),
        )


@pytest.mark.parametrize(
    "url",
    (
        "https://vclib.online",
        "https://pt.vclib.online/login.php",
        "https://photo.vclib.online/image.png",
    ),
)
def test_vclib_adapter_accepts_vclib_wildcard_hosts(url: str):
    """VC-Lib 应允许主域及其 HTTPS 子域。"""
    assert VclibLoginAdapter._build_origin(url, VCLIB_DEFINITION).endswith(
        "vclib.online",
    )


@pytest.mark.parametrize(
    "url",
    (
        "https://vclib.evil.com",
        "https://notvclib.online",
        "http://pt.vclib.online",
    ),
)
def test_vclib_adapter_rejects_lookalike_or_insecure_hosts(url: str):
    """VC-Lib 泛域名不得误放行相似域名或 HTTP 地址。"""
    with pytest.raises(ValueError, match="站点地址无效"):
        VclibLoginAdapter._build_origin(url, VCLIB_DEFINITION)


def test_browser_gateway_rejects_depiler_only_sites():
    """仅支持 Depiler 的站点不得落入 Browser 登录实现。"""
    service = SiteLoginService(Settings())
    site_keys = (
        "audiences",
        "pter",
        "zmpt",
        "qingwa",
        "ubits",
        "52movie",
        "luckpt",
        "hitpt",
    )

    for site_key in site_keys:
        with pytest.raises(ValueError, match="未配置自动登录适配器"):
            service.login(
                SiteLoginRequest(
                    request_id=f"request-{site_key}",
                    site_key=site_key,
                    account_id=1,
                    site_url="https://example.com",
                    credentials={},
                ),
            )


def test_dstudio_adapter_accepts_its_primary_host():
    """Depth Studio 的凭据只能提交到 dstudio.me。"""
    from app.site_login.dstudio import DEFINITION, DstudioLoginAdapter

    assert DstudioLoginAdapter._build_origin(
        "https://dstudio.me/login.php", DEFINITION,
    ) == "https://dstudio.me"

    with pytest.raises(ValueError, match="站点地址无效"):
        DstudioLoginAdapter._build_origin("https://dstudio.me.evil.example", DEFINITION)


def test_sunnypt_adapter_rejects_non_sunnypt_target():
    """SunnyPT 凭据不得被发送到配置错误的第三方域名。"""
    adapter = SunnyPtLoginAdapter(
        Settings(),
        _AllowAllGuard(),
        context_factory=lambda **_: None,
    )

    with pytest.raises(ValueError, match="站点地址无效"):
        adapter.login(
            SiteLoginRequest(
                request_id="request-3",
                site_key="sunnypt",
                account_id=1,
                site_url="https://example.com",
                credentials={"username": "tester", "password": "secret"},
            ),
        )


def test_btschool_classifies_login_results():
    """BTSCHOOL 应区分验证码、凭据错误和已登录首页。"""
    assert BtschoolLoginAdapter._classify_result(
        "https://pt.btschool.club/takelogin.php",
        "<h2>失败</h2><td>图片代码无效！图片代码已被清除！</td>",
    ) == "captcha_error"
    assert BtschoolLoginAdapter._classify_result(
        "https://pt.btschool.club/takelogin.php",
        "<h2>登录失败！</h2><td>用户名或密码不正确！或者你还没有通过验证</td>",
    ) == "credential_error"
    assert BtschoolLoginAdapter._classify_result(
        "https://pt.btschool.club/index.php",
        '<div>欢迎回来</div><a href="logout.php">退出</a>',
    ) == "success"
    assert BtschoolLoginAdapter._classify_result(
        "https://pt.btschool.club/login.php",
        "<title>BTSCHOOL :: 首页</title>"
        '<div>欢迎回来 <a href="userdetails.php?id=1">tester</a></div>'
        '<a href="logout.php">退出</a>',
    ) == "success"


def test_btschool_adapter_rejects_non_btschool_target():
    """BTSCHOOL 凭据不得发送到第三方域名。"""
    adapter = BtschoolLoginAdapter(
        Settings(),
        _AllowAllGuard(),
        recognizer=lambda _: "abcd",
        context_factory=lambda **_: None,
    )

    with pytest.raises(ValueError, match="站点地址无效"):
        adapter.login(
            SiteLoginRequest(
                request_id="request-4",
                site_key="btschool",
                account_id=0,
                site_url="https://example.com",
                credentials={"username": "tester", "password": "secret"},
            ),
        )


def test_crabpt_classifies_login_results():
    """蟹黄堡应复用 NexusPHP 验证码错误、凭据错误和首页成功判定。"""
    assert CrabptLoginAdapter._classify_result(
        "https://crabpt.vip/takelogin.php",
        "<h2>失败</h2><td>图片代码无效！图片代码已被清除！</td>",
    ) == "captcha_error"
    assert CrabptLoginAdapter._classify_result(
        "https://crabpt.vip/takelogin.php",
        "<h2>登录失败！</h2><td>用户名或密码不正确！或者你还没有通过验证</td>",
    ) == "credential_error"
    assert CrabptLoginAdapter._classify_result(
        "https://crabpt.vip/login.php",
        "<title>蟹黄堡 :: 首页 - Powered by NexusPHP</title>"
        '<div>欢迎回来 <a href="userdetails.php?id=1">tester</a></div>'
        '<a href="logout.php">退出</a>',
    ) == "success"


def test_crabpt_adapter_rejects_non_crabpt_target():
    """蟹黄堡账号凭据不得发送到第三方域名。"""
    adapter = CrabptLoginAdapter(
        Settings(),
        _AllowAllGuard(),
        recognizer=lambda _: "abcd",
        context_factory=lambda **_: None,
    )

    with pytest.raises(ValueError, match="站点地址无效"):
        adapter.login(
            SiteLoginRequest(
                request_id="request-5",
                site_key="crabpt",
                account_id=0,
                site_url="https://example.com",
                credentials={"username": "tester", "password": "secret"},
            ),
        )


def test_ptcafe_classifies_login_results():
    """咖啡应复用 NexusPHP 验证码错误、凭据错误和首页成功判定。"""
    assert PtCafeLoginAdapter._classify_result(
        "https://ptcafe.club/takelogin.php",
        "<h2>失败</h2><td>图片代码无效！图片代码已被清除！</td>",
    ) == "captcha_error"
    assert PtCafeLoginAdapter._classify_result(
        "https://ptcafe.club/takelogin.php",
        "<h2>登录失败！</h2><td>用户名或密码不正确！或者你还没有通过验证</td>",
    ) == "credential_error"
    assert PtCafeLoginAdapter._classify_result(
        "https://ptcafe.club/login.php",
        "<title>咖啡 :: 首页 - Powered by NexusPHP</title>"
        '<div>欢迎回来 <a href="userdetails.php?id=1">tester</a></div>'
        '<a href="logout.php">退出</a>',
    ) == "success"


def test_ptcafe_adapter_rejects_non_ptcafe_target():
    """咖啡账号凭据不得发送到第三方域名。"""
    adapter = PtCafeLoginAdapter(
        Settings(),
        _AllowAllGuard(),
        recognizer=lambda _: "abcd",
        context_factory=lambda **_: None,
    )

    with pytest.raises(ValueError, match="站点地址无效"):
        adapter.login(
            SiteLoginRequest(
                request_id="request-6",
                site_key="ptcafe",
                account_id=0,
                site_url="https://example.com",
                credentials={"username": "tester", "password": "secret"},
            ),
        )


def test_totp_matches_rfc_6238_sha1_vector():
    """六位 TOTP 应匹配 RFC 6238 SHA-1 测试向量的后六位。"""
    assert generate_totp(
        "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        timestamp=59,
    ) == "287082"


def test_pter_classifies_login_results():
    """猫站应识别 Turnstile 失败、账号失败和已登录首页。"""
    assert PterLoginAdapter._classify_result(
        "https://pterclub.net/takelogin.php",
        "<h2>Are you a bot?</h2><td>Verify not success! 验证未通过!</td>",
    ) == "turnstile_error"
    assert PterLoginAdapter._classify_result(
        "https://pterclub.net/takelogin.php",
        "<h2>登录失败！</h2><td>用户名或密码不正确！或者你还没有通过验证</td>",
    ) == "credential_error"
    assert PterLoginAdapter._classify_result(
        "https://pterclub.net/login.php",
        "<title>ＰＴ之友俱乐部 :: 首页 PTerClub</title>"
        '<div>欢迎回来 <a href="userdetails.php?id=1">tester</a></div>'
        '<a href="#" data-url="logout.php">退出</a>',
    ) == "success"


def test_pter_adapter_rejects_non_pter_target():
    """猫站账号、密码及2FA密钥不得发送到第三方域名。"""
    adapter = PterLoginAdapter(
        Settings(),
        _AllowAllGuard(),
        context_factory=lambda **_: None,
    )

    with pytest.raises(ValueError, match="站点地址无效"):
        adapter.login(
            SiteLoginRequest(
                request_id="request-7",
                site_key="pter",
                account_id=0,
                site_url="https://example.com",
                credentials={
                    "username": "tester",
                    "password": "secret",
                    "twoFactorSecret": "JBSWY3DPEHPK3PXP",
                },
            ),
        )


class _AtomicSubmitPage:
    """记录动态表单原子提交传入页面的参数。"""

    def __init__(self, result: dict):
        self.result = result
        self.arguments: dict | None = None

    def evaluate(self, _: str, arguments: dict) -> dict:
        self.arguments = arguments
        return self.result


def test_pttime_uses_atomic_dom_submit_for_dynamic_login_form():
    """PTTime 应在同一次 DOM 操作中重新定位、填写并提交动态表单。"""
    page = _AtomicSubmitPage({"ok": True})

    PttimeLoginAdapter._atomic_dom_submit(
        page,
        PTTIME_DEFINITION,
        "https://www.pttime.org",
        "tester",
        "secret",
    )

    assert PTTIME_DEFINITION.atomic_dom_submit is True
    assert page.arguments == {
        "formSelector": 'form[action$="takelogin.php"][method="post"]',
        "submitSelector": 'button[type="submit"]',
        "expectedOrigin": "https://www.pttime.org",
        "username": "tester",
        "password": "secret",
    }


def test_pttime_atomic_dom_submit_rejects_changed_form_action():
    """PTTime 动态表单提交前仍须校验提交目标域名。"""
    page = _AtomicSubmitPage({"ok": False, "reason": "action-origin-invalid"})

    with pytest.raises(ValueError, match="登录表单提交地址无效"):
        PttimeLoginAdapter._atomic_dom_submit(
            page,
            PTTIME_DEFINITION,
            "https://www.pttime.org",
            "tester",
            "secret",
        )


def test_agsvpt_registers_ajax_login_and_optional_totp():
    from app.site_login.agsvpt import DEFINITION, AgsvptLoginAdapter

    service = SiteLoginService(Settings())
    assert any(adapter.supports("agsvpt") for adapter in service._adapters)
    assert DEFINITION.form_selector == 'form[onsubmit*="handleLogin"]'
    assert DEFINITION.submit_selector == "#loginBtn"
    assert DEFINITION.two_factor_field == "two_step_code"
    assert DEFINITION.challenge is False
    assert DEFINITION.image_captcha is False
    for host in ("www.agsvpt.com", "pt.agsvpt.cn", "new.agsvpt.cn"):
        assert AgsvptLoginAdapter._build_origin(f"https://{host}/login.php", DEFINITION) == f"https://{host}"
    for url in ("https://agsvpt.com.evil.example/", "https://evilagsvpt.cn/", "http://www.agsvpt.com/"):
        with pytest.raises(ValueError):
            AgsvptLoginAdapter._build_origin(url, DEFINITION)
    assert AgsvptLoginAdapter._classify(
        "https://www.agsvpt.com/index.php",
        '<a href="logout.php">退出</a><a class="User_Name" href="userdetails.php?id=12345">tester</a>',
        DEFINITION,
    ) == "success"
    assert AgsvptLoginAdapter._classify(
        "https://www.agsvpt.com/login.php",
        '<form onsubmit="handleLogin(event)"><input name="password"></form>',
        DEFINITION,
    ) == "unknown"


def test_tjupt_adapter_uses_native_javascript_login_button():
    service = SiteLoginService(Settings())
    assert any(adapter.supports("tjupt") for adapter in service._adapters)
    assert TJUPT_DEFINITION.hosts == ("tjupt.org", "www.tjupt.org")
    assert TJUPT_DEFINITION.image_captcha is False
    assert TJUPT_DEFINITION.form_selector == 'form[action$="takelogin.php"][method="post"]'
    assert TJUPT_DEFINITION.submit_selector == 'input[type="button"][value="登录"]'
