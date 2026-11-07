"""FluxTorrent native React login; its page owns the server-issued PoW challenge."""
import logging
import time
import unicodedata
from urllib.parse import urlparse

from app.browser_shared import close_browser_context, cookie_header_for_host
from app.models import SiteLoginCredential, SiteLoginResponse
from app.site_login.shared import ConfiguredSiteLoginAdapter, SiteDefinition
from app.totp import generate_totp

logger = logging.getLogger(__name__)
DEFINITION = SiteDefinition("hxpt", "好学", ("www.hxpt.org", "hxpt.org"), "www.hxpt.org",
    login_path="/login", form_selector="form.bz-form", submit_selector='button.bz-submit[type="submit"]')


class HxptLoginAdapter(ConfiguredSiteLoginAdapter):
    def __init__(self, settings, url_guard, recognizer=None, context_factory=None):
        super().__init__(settings, url_guard, DEFINITION, recognizer, context_factory)

    def login(self, request):
        started = time.monotonic()
        username = request.credentials.get("username", "").strip()
        password = request.credentials.get("password", "")
        if not username or not password:
            return self._failure(request, started, "好学自动登录需要账号和密码")
        origin = self._build_origin(str(request.site_url), DEFINITION)
        timeout = min(request.timeout_seconds or self._settings.default_timeout_seconds, self._settings.max_timeout_seconds)
        context = None
        outcomes = []
        try:
            self._url_guard.ensure_allowed(f"{origin}/login")
            context = self._launch_context()
            self._install_multi_request_guard(context, DEFINITION, [])
            page = context.new_page()
            page.set_default_timeout(timeout * 1000)
            page.goto(f"{origin}/login", wait_until="load", timeout=timeout * 1000)
            self._ensure_allowed_page_url(page.url, DEFINITION)
            form = page.locator(DEFINITION.form_selector)
            form.wait_for(state="visible")

            def record(response):
                if urlparse(response.url).path != "/api/v1/auth/login":
                    return
                try:
                    code = response.json().get("code")
                    if isinstance(code, int):
                        outcomes.append(code)
                except Exception:
                    pass

            page.on("response", record)
            form.locator('input[autocomplete="username"]').fill(username)
            form.locator('input[autocomplete="current-password"]').fill(password)
            remember = form.locator('.bz-remember input[type="checkbox"]')
            if not remember.is_checked():
                remember.check()
            secret = request.credentials.get("twoFactorSecret", "").strip()
            if secret:
                toggle = form.locator('.bz-totp-toggle')
                if toggle.get_attribute("aria-expanded") != "true":
                    toggle.click()
                form.locator('input[inputmode="numeric"][maxlength="6"]').fill(generate_totp(secret, minimum_validity_seconds=5))
            form.locator(DEFINITION.submit_selector).click()
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                self._ensure_allowed_page_url(page.url, DEFINITION)
                if outcomes and outcomes[-1] not in (0, 2012):
                    messages = {2004:"账号或密码不正确", 2010:"需要配置两步验证密钥", 2011:"两步验证码不正确", 1015:"登录请求过于频繁"}
                    return self._failure(request, started, "好学" + messages.get(outcomes[-1], f"登录失败（code {outcomes[-1]}）"))
                if urlparse(page.url).path != "/login" and not page.locator(DEFINITION.form_selector).count():
                    break
                page.wait_for_timeout(250)
            else:
                return self._failure(request, started, "好学登录等待超时")
            origin = self._build_origin(page.url, DEFINITION)
            self._url_guard.ensure_allowed(f"{origin}/api/v1/me")
            verified = page.evaluate("""async () => {
                const response = await fetch('/api/v1/me', {credentials:'same-origin', cache:'no-store', redirect:'error'});
                const body = await response.json(), data = body.data || {};
                return {ok:response.ok && body.code === 0, id:data.id, username:data.username,
                    reset:data.must_reset_password, userAgent:navigator.userAgent, language:navigator.language};
            }""")
            if (not verified.get("ok") or type(verified.get("id")) is not int or verified["id"] < 1
                    or unicodedata.normalize("NFKC", str(verified.get("username", ""))).casefold()
                    != unicodedata.normalize("NFKC", username).casefold()):
                return self._failure(request, started, "好学登录后的账号复核失败")
            if verified.get("reset"):
                return self._failure(request, started, "好学需要先在站点完成密码更新")
            cookies = context.cookies(f"{origin}/api/v1/me")
            cookie = cookie_header_for_host(cookies, urlparse(origin).hostname)
            if not cookie:
                return self._failure(request, started, "好学登录成功但未返回 Cookie")
            csrf = next((c["value"] for c in cookies if c.get("name") == "flux_csrf"), None)
            return SiteLoginResponse(request_id=request.request_id, site_key=request.site_key, success=True,
                message="好学自动登录成功", duration_ms=int((time.monotonic() - started) * 1000),
                credential=SiteLoginCredential(cookie=cookie, headers={"Accept":"application/json", "Origin":origin,
                    "Referer":f"{origin}/", "User-Agent":verified.get("userAgent", ""),
                    "Accept-Language":verified.get("language", "zh-CN"), **({"X-CSRF-Token":csrf} if csrf else {})}))
        except Exception as error:
            logger.error("HXPT login failed: request_id=%s error_type=%s", request.request_id, type(error).__name__)
            return self._failure(request, started, "好学自动登录请求失败，请检查账号和两步验证配置")
        finally:
            if context is not None:
                close_browser_context(context, logger, "好学", request.request_id)
