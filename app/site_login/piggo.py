"""Piggo's first-party SPA login, with SRP and signed account verification."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import re
import secrets
import time
import unicodedata
from collections.abc import Callable
from urllib.parse import urlparse

from app.browser_runtime import launch_isolated_context
from app.browser_shared import close_browser_context
from app.config import Settings
from app.models import SiteLoginCredential, SiteLoginRequest, SiteLoginResponse
from app.security import OutboundUrlGuard
from app.site_login.base import SiteLoginAdapter
from app.site_login.piggo_srp import piggo_srp_proof, verify_piggo_srp_m2

logger = logging.getLogger("elysium.browser_gateway.site_login.piggo")
_HEX32 = re.compile(r"[a-f0-9]{32}")
_HEX64 = re.compile(r"[a-f0-9]{64}", re.I)
_API_METHODS = {
    "/v1/web/auth/guest-config": "GET",
    "/v1/web/auth/srp/challenge": "POST",
    "/v1/web/auth/srp/login": "POST",
    "/v1/web/login": "POST",
    "/v1/web/auth/sign": "GET",
    "/v1/web/me": "GET",
    "/v1/web/me/lab-unlock/srp/challenge": "POST",
    "/v1/web/me/lab-unlock/srp": "POST",
}

_WAIT_FOR_READY = r"""
() => location.protocol === "https:" && location.hostname === "piggo.me"
  && document.readyState !== "loading"
  && /^[a-f0-9]{32}$/.test(String(window.__ptvisitorid || "").toLowerCase())
  && !document.querySelector('#challenge-form, #cf-challenge-running, #slg-box, #slg-title')
"""

_PAGE_METADATA = r"""
({ origin }) => {
  if (location.origin !== origin || location.protocol !== "https:" || location.hostname !== "piggo.me") {
    throw new Error("unexpected login origin");
  }
  return { visitorId: String(window.__ptvisitorid || "").toLowerCase(), userAgent: navigator.userAgent, language: navigator.language };
}
"""

_API_REQUEST = r"""
async ({ origin, path, method, body, headers, timeoutMs }) => {
  if (location.origin !== origin || location.protocol !== "https:" || location.hostname !== "piggo.me") {
    throw new Error("unexpected login origin");
  }
  const target = new URL(path, location.origin);
  const methods = {
    "/v1/web/auth/guest-config": "GET", "/v1/web/auth/srp/challenge": "POST",
    "/v1/web/auth/srp/login": "POST", "/v1/web/login": "POST",
    "/v1/web/auth/sign": "GET", "/v1/web/me": "GET",
    "/v1/web/me/lab-unlock/srp/challenge": "POST", "/v1/web/me/lab-unlock/srp": "POST"
  };
  if (target.origin !== origin || target.username || target.password || target.search || target.hash
    || methods[target.pathname] !== method) throw new Error("unexpected login API");
  const controller = new AbortController();
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => { controller.abort(); reject(new Error("login timeout")); }, timeoutMs);
  });
  try {
    return await Promise.race([timeout, (async () => {
      const response = await fetch(target.href, {
        method, credentials: "same-origin", cache: "no-store", redirect: "error",
        headers, signal: controller.signal,
        ...(body === null ? {} : { body: JSON.stringify(body) })
      });
      const text = await response.text();
      return { status: response.status, body: text.slice(0, 65536), truncated: text.length > 65536 };
    })()]);
  } finally { clearTimeout(timer); }
}
"""

_STORE_SESSION = r"""
({ origin, token, user, deadlineMs }) => {
  if (location.origin !== origin || location.protocol !== "https:" || location.hostname !== "piggo.me") {
    throw new Error("unexpected login origin");
  }
  if (!Number.isFinite(deadlineMs) || Date.now() >= deadlineMs) throw new Error("login timeout");
  const saved = { id: user.id, username: user.username, has_passkey: !!user.has_passkey, srp: !!user.srp };
  if (Object.hasOwn(user, "can_upload")) saved.can_upload = !!user.can_upload;
  if (Object.hasOwn(user, "can_access_panel")) saved.can_access_panel = !!user.can_access_panel;
  if (Date.now() >= deadlineMs) throw new Error("login timeout");
  localStorage.setItem("pig_token", token);
  localStorage.setItem("pig_user", JSON.stringify(saved));
  return localStorage.getItem("pig_token") === token;
}
"""


class _PiggoLoginError(Exception):
    """Carries only a fixed, credential-free diagnostic."""


class PiggoLoginAdapter(SiteLoginAdapter):
    def __init__(
        self,
        settings: Settings,
        url_guard: OutboundUrlGuard,
        recognizer: object | None = None,
        context_factory: Callable[..., object] | None = None,
    ):
        self._settings = settings
        self._url_guard = url_guard
        self._context_factory = context_factory

    def supports(self, site_key: str) -> bool:
        return site_key.strip().lower() == "piggo"

    def login(self, request: SiteLoginRequest) -> SiteLoginResponse:
        started_at = time.monotonic()
        timeout = min(request.timeout_seconds or self._settings.default_timeout_seconds, self._settings.max_timeout_seconds)
        deadline = started_at + timeout
        username = request.credentials.get("username", "").strip()
        password = request.credentials.get("password", "")
        if not username or not password:
            return self._failure(request, started_at, "猪猪自动登录需要账号和密码")
        context = None
        try:
            origin = self._build_origin(str(request.site_url))
            login_url = f"{origin}/login"
            self._url_guard.ensure_allowed(login_url)
            context = launch_isolated_context(self._settings, self._context_factory, force_headed=self._settings.challenge_headed)
            self._install_request_guard(context)
            page = context.new_page()
            page.set_default_timeout(self._remaining_ms(deadline))
            page.goto(login_url, wait_until="domcontentloaded", timeout=self._remaining_ms(deadline))
            self._ensure_page(page, origin)
            # Fingerprinting and Cloudflare can finish well after DOMContentLoaded.
            # Wait within the one overall budget, without changing the native global.
            try:
                page.wait_for_function(_WAIT_FOR_READY, timeout=self._remaining_ms(deadline), polling=100)
            except Exception:
                raise _PiggoLoginError("猪猪浏览器安全验证或页面初始化未完成，请在原站完成验证后重试") from None
            self._ensure_page(page, origin)
            self._remaining_ms(deadline)
            metadata = page.evaluate(_PAGE_METADATA, {"origin": origin})
            if not isinstance(metadata, dict):
                raise _PiggoLoginError("猪猪登录未取得有效浏览器标识")
            visitor_id = metadata.get("visitorId")
            if not isinstance(visitor_id, str) or _HEX32.fullmatch(visitor_id) is None:
                raise _PiggoLoginError("猪猪登录未取得有效浏览器标识")
            config = self._request(page, origin, "/v1/web/auth/guest-config", None, deadline, visitor_id)
            self._check_challenge(config)
            if type(config.get("srp")) is not bool:
                raise _PiggoLoginError("猪猪未确认登录协议，请在原站登录后重试")
            if config["srp"]:
                challenge = self._request(page, origin, "/v1/web/auth/srp/challenge", {"username": username}, deadline, visitor_id)
                self._check_challenge(challenge)
                ticket = challenge.get("ticket")
                if not isinstance(ticket, str) or not ticket or len(ticket) > 2048:
                    raise _PiggoLoginError("猪猪 SRP 挑战票据无效")
                try:
                    proof = piggo_srp_proof(challenge.get("i") or username, challenge.get("s"), challenge.get("B"), password)
                except (TypeError, ValueError):
                    raise _PiggoLoginError("猪猪 SRP 挑战参数无效") from None
                self._remaining_ms(deadline)
                login = self._request(page, origin, "/v1/web/auth/srp/login", {
                    "ticket": ticket, "a": proof.a_hex, "m1": proof.m1_hex,
                }, deadline, visitor_id)
                self._check_challenge(login)
                if not verify_piggo_srp_m2(proof.expected_m2_hex, login.get("m2")):
                    raise _PiggoLoginError("猪猪 SRP 服务器证据校验失败，已停止登录")
            else:
                # Password login is allowed only when this site explicitly disables SRP.
                login = self._request(page, origin, "/v1/web/login", {"username": username, "password": password}, deadline, visitor_id)
                self._check_challenge(login)
            token = login.get("token")
            user = login.get("user")
            if not isinstance(token, str) or not token.strip() or len(token) > 16384 or any(character.isspace() for character in token):
                raise _PiggoLoginError("猪猪登录未返回有效 Bearer Token")
            token = token.strip()
            if not self._valid_user(user, username):
                raise _PiggoLoginError("猪猪登录后账号复核失败")
            auth = self._request(page, origin, "/v1/web/auth/sign", None, deadline, visitor_id, token=token, unlock_credentials=(username, password))
            sign = auth.get("sign")
            if not isinstance(sign, str) or _HEX64.fullmatch(sign) is None:
                raise _PiggoLoginError("猪猪登录后未返回有效请求签名")
            me = self._request(page, origin, "/v1/web/me", None, deadline, visitor_id, token=token, signing_key=sign, unlock_credentials=(username, password))
            current_user = me.get("user")
            if not self._valid_user(current_user, username) or current_user["id"] != user["id"]:
                raise _PiggoLoginError("猪猪登录后账号复核失败")
            self._ensure_page(page, origin)
            self._remaining_ms(deadline)
            session_deadline_ms = int(time.time() * 1000) + self._remaining_ms(deadline)
            if page.evaluate(_STORE_SESSION, {"origin": origin, "token": token, "user": current_user, "deadlineMs": session_deadline_ms}) is not True:
                raise _PiggoLoginError("猪猪登录后未能保存已验证会话")
            self._remaining_ms(deadline)
            language = str(metadata.get("language") or "zh-CN").strip()
            return SiteLoginResponse(
                request_id=request.request_id, site_key=request.site_key, success=True,
                message="猪猪自动登录成功（已验证当前账号）",
                credential=SiteLoginCredential(
                    bearer_token=token, cookie="",
                    headers={
                        "Accept": "application/json", "Authorization": f"Bearer {token}",
                        "User-Agent": str(metadata.get("userAgent") or "").strip(),
                        "Accept-Language": f"{language},zh-CN;q=0.9,zh;q=0.8,en;q=0.7",
                        "Origin": origin, "Referer": f"{origin}/",
                    },
                ),
                duration_ms=int((time.monotonic() - started_at) * 1000),
            )
        except _PiggoLoginError as error:
            return self._failure(request, started_at, str(error))
        except Exception as error:
            # Browser exceptions and server messages can include account secrets.
            logger.error("猪猪Browser自动登录异常: request_id=%s error_type=%s", request.request_id, type(error).__name__)
            return self._failure(request, started_at, "猪猪自动登录请求异常或浏览器验证未完成")
        finally:
            if context is not None:
                close_browser_context(context, logger, "猪猪", request.request_id)

    def _request(self, page, origin: str, path: str, body: dict | None, deadline: float, visitor_id: str, *, token: str = "", signing_key: str = "", unlock_credentials: tuple[str, str] | None = None) -> dict:
        self._ensure_page(page, origin)
        method = _API_METHODS.get(path)
        if method is None or (method == "GET" and body is not None):
            raise _PiggoLoginError("猪猪登录接口地址无效")
        self._url_guard.ensure_allowed(f"{origin}{path}")
        ts = str(int(time.time()))
        headers = {
            "Accept": "application/json", "X-Requested-With": "XMLHttpRequest",
            "visitorId": visitor_id, "ts": ts, "version": "1.0.0", "webversion": "1",
        }
        if body is not None:
            headers["Content-Type"] = "application/json"
        if token:
            headers["Authorization"] = f"Bearer {token}"
        if signing_key:
            nonce = secrets.token_hex(16)
            headers["X-Spa-Nonce"] = nonce
            normalized_path = path.strip("/").lower()
            headers["X-Spa-Hmac"] = hmac.new(signing_key.encode("ascii"), f"{method}\n{normalized_path}\n{ts}\n{nonce}".encode("utf-8"), hashlib.sha256).hexdigest()
        result = page.evaluate(_API_REQUEST, {
            "origin": origin, "path": path, "method": method, "body": body, "headers": headers,
            "timeoutMs": self._remaining_ms(deadline),
        })
        self._remaining_ms(deadline)
        if not isinstance(result, dict) or result.get("truncated") is True or type(result.get("status")) is not int:
            raise _PiggoLoginError("猪猪接口返回无效，可能需要在原站完成浏览器验证")
        status = result["status"]
        try:
            envelope = json.loads(result.get("body")) if isinstance(result.get("body"), str) else None
        except json.JSONDecodeError:
            envelope = None
        # Only the site's explicit machine-readable signal authorizes replay.
        # Generic 401/403/423 responses can have unrelated causes.
        if self._idle_locked(envelope):
            if not token or unlock_credentials is None or "/lab-unlock/" in path:
                raise _PiggoLoginError("猪猪页面仍处于空闲锁定状态，已停止自动解锁")
            self._unlock(page, origin, deadline, visitor_id, token, *unlock_credentials)
            return self._request(page, origin, path, body, deadline, visitor_id, token=token, signing_key=signing_key)
        if not isinstance(envelope, dict) or not {"code", "data", "msg"}.issubset(envelope) or type(envelope.get("code")) is not int:
            raise _PiggoLoginError(f"猪猪接口返回无效，可能需要在原站完成浏览器验证（HTTP {status}）")
        if not 200 <= status < 300 or envelope["code"] != 0:
            raise _PiggoLoginError(self._error_message(status, envelope))
        if not isinstance(envelope["data"], dict):
            raise _PiggoLoginError("猪猪接口返回无效，可能需要在原站完成浏览器验证")
        return envelope["data"]

    def _unlock(self, page, origin: str, deadline: float, visitor_id: str, token: str, username: str, password: str) -> None:
        # The official SPA exempts lab-unlock from HMAC signing so that a locked
        # signing-key bootstrap can be recovered with the current Bearer session.
        challenge = self._request(page, origin, "/v1/web/me/lab-unlock/srp/challenge", None, deadline, visitor_id, token=token)
        self._check_challenge(challenge)
        ticket = challenge.get("ticket")
        if not isinstance(ticket, str) or not ticket or len(ticket) > 2048:
            raise _PiggoLoginError("猪猪解锁 SRP 挑战票据无效")
        identity = challenge.get("i")
        if not self._same_username(identity, username):
            raise _PiggoLoginError("猪猪解锁 SRP 挑战账号复核失败")
        try:
            proof = piggo_srp_proof(identity, challenge.get("s"), challenge.get("B"), password)
        except (TypeError, ValueError):
            raise _PiggoLoginError("猪猪解锁 SRP 挑战参数无效") from None
        self._remaining_ms(deadline)
        unlocked = self._request(page, origin, "/v1/web/me/lab-unlock/srp", {"ticket": ticket, "a": proof.a_hex, "m1": proof.m1_hex}, deadline, visitor_id, token=token)
        self._check_challenge(unlocked)
        if not verify_piggo_srp_m2(proof.expected_m2_hex, unlocked.get("m2")):
            raise _PiggoLoginError("猪猪解锁 SRP 服务器证据校验失败，已停止解锁")

    @staticmethod
    def _idle_locked(envelope: object) -> bool:
        if not isinstance(envelope, dict):
            return False
        data = envelope.get("data")
        return envelope.get("code") == "idle_locked" or (isinstance(data, dict) and data.get("code") == "idle_locked")

    def _ensure_page(self, page, origin: str) -> None:
        if self._build_origin(page.url) != origin:
            raise _PiggoLoginError("猪猪登录页面已离开本站 HTTPS 地址")

    def _install_request_guard(self, context) -> None:
        def guard(route):
            url = str(route.request.url)
            if urlparse(url).scheme in {"data", "blob"}:
                route.continue_()
                return
            try:
                parsed = urlparse(url)
                if not (
                    parsed.scheme == "https" and parsed.hostname == "challenges.cloudflare.com"
                    and parsed.port in {None, 443} and parsed.username is None and parsed.password is None
                ):
                    self._build_origin(url)
                self._url_guard.ensure_allowed(url)
            except ValueError:
                route.abort()
                return
            route.continue_()
        context.route("**/*", guard)

    @staticmethod
    def _build_origin(url: str) -> str:
        parsed = urlparse(url)
        if (
            parsed.scheme != "https" or (parsed.hostname or "").lower() != "piggo.me"
            or parsed.port not in {None, 443} or parsed.username is not None or parsed.password is not None
        ):
            raise ValueError("猪猪站点地址无效")
        return "https://piggo.me"

    @staticmethod
    def _valid_user(value: object, username: str) -> bool:
        return isinstance(value, dict) and type(value.get("id")) is int and value["id"] > 0 and value.get("enabled") is not False and PiggoLoginAdapter._same_username(value.get("username"), username)

    @staticmethod
    def _same_username(value: object, username: str) -> bool:
        return isinstance(value, str) and bool(value.strip()) and unicodedata.normalize("NFKC", value.strip()).casefold() == unicodedata.normalize("NFKC", username.strip()).casefold()

    @staticmethod
    def _remaining_ms(deadline: float) -> int:
        remaining = int((deadline - time.monotonic()) * 1000)
        if remaining < 1:
            raise _PiggoLoginError("猪猪自动登录总等待时间已到，请稍后重试")
        return remaining

    @staticmethod
    def _check_challenge(payload: dict) -> None:
        if any(payload.get(key) is True for key in ("captcha", "need_captcha", "captcha_required")):
            raise _PiggoLoginError("猪猪登录需要验证码，请在原站完成验证后重试")
        if any(payload.get(key) is True for key in ("two_factor_required", "need_2fa", "require_2fa", "otp_required")) or payload.get("status") in {"two_factor_required", "otp_required"}:
            raise _PiggoLoginError("猪猪登录需要二次验证，请在原站完成验证后重试")

    @staticmethod
    def _error_message(status: int, envelope: dict) -> str:
        data = envelope.get("data") if isinstance(envelope.get("data"), dict) else {}
        text = " ".join(str(value) for value in (envelope.get("msg"), data.get("msg"), data.get("code"), data.get("status")))
        if any(data.get(key) is True for key in ("captcha", "need_captcha", "captcha_required")) or re.search(r"captcha|验证码|驗證碼|人机|人機", text, re.I):
            return "猪猪登录需要验证码，请在原站完成验证后重试"
        if re.search(r"two.?factor|2fa|otp|二次验证|两步|兩步|二步|动态口令", text, re.I):
            return "猪猪登录需要二次验证，请在原站完成验证后重试"
        code = envelope.get("code")
        effective_status = status if not 200 <= status < 300 else code if type(code) is int and 400 <= code <= 599 else status
        if effective_status == 401:
            return "猪猪账号或登录凭据未通过验证（HTTP 401）"
        if effective_status == 429:
            return "猪猪登录请求过于频繁，请稍后重试（HTTP 429）"
        return f"猪猪站点拒绝登录请求或响应无效（HTTP {effective_status}）"

    @staticmethod
    def _failure(request: SiteLoginRequest, started_at: float, message: str) -> SiteLoginResponse:
        return SiteLoginResponse(request_id=request.request_id, site_key=request.site_key, success=False, message=message, duration_ms=int((time.monotonic() - started_at) * 1000))
