"""FluxTorrent native form and session verification, with no live credentials."""
from unittest.mock import Mock
import pytest
from app.config import Settings
from app.models import SiteLoginRequest
from app.site_login.hxpt import DEFINITION, HxptLoginAdapter


class Control:
    def __init__(self, page, selector):
        self.page, self.selector = page, selector
    def fill(self, value): self.page.fills[self.selector] = value
    def is_checked(self): return self.page.remember
    def check(self): self.page.remember = True
    def get_attribute(self, name): return "false"
    def click(self):
        if "bz-submit" not in self.selector:
            self.page.revealed = True
            return
        self.page.submits += 1
        self.page.emit(self.page.code)
        if self.page.code == 0: self.page.url = "https://www.hxpt.org/torrents"


class Form:
    def __init__(self, page): self.page = page
    def wait_for(self, **kwargs): pass
    def locator(self, selector): return Control(self.page, selector)
    def count(self): return int(self.page.url.endswith("/login"))


class Page:
    def __init__(self, code=0, username="fixture-user", cookies=True):
        self.url = "https://www.hxpt.org/login"
        self.code, self.username = code, username
        self.fills, self.submits = {}, 0
        self.remember = self.revealed = False
        self.evaluate = Mock(return_value={"ok":True, "id":42, "username":username, "userAgent":"fixture-agent", "language":"zh-CN"})
        self.goto = Mock()
        self.set_default_timeout = Mock()
        self.callback = None
    def locator(self, selector):
        assert selector == "form.bz-form"
        return Form(self)
    def on(self, event, callback):
        assert event == "response"
        self.callback = callback
    def emit(self, code):
        response = Mock(url="https://www.hxpt.org/api/v1/auth/login")
        response.json.return_value = {"code":code}
        self.callback(response)
    def wait_for_timeout(self, timeout):
        assert self.code == 2012
        self.emit(0)
        self.url = "https://www.hxpt.org/torrents"


def setup(code=0, username="fixture-user", cookies=True):
    page, context, guard = Page(code, username), Mock(), Mock()
    context.new_page.return_value = page
    context.cookies.return_value = [
        {"name":"flux_auth", "value":"fixture-session", "domain":".hxpt.org"},
        {"name":"flux_csrf", "value":"fixture-csrf", "domain":".hxpt.org"},
        {"name":"other", "value":"ignored", "domain":"other.test"},
    ] if cookies else []
    adapter = HxptLoginAdapter(Settings(), guard, context_factory=lambda **_: context)
    request = SiteLoginRequest(request_id="hxpt-fixture", site_key="hxpt", account_id=1,
        site_url="https://www.hxpt.org/", timeout_seconds=2,
        credentials={"username":"fixture-user", "password":"fixture-password"})
    return adapter, request, page, context, guard


def test_native_login_uses_new_controls_and_verifies_real_session():
    adapter, request, page, context, guard = setup()
    result = adapter.login(request)
    assert result.success
    assert page.fills == {'input[autocomplete="username"]':"fixture-user", 'input[autocomplete="current-password"]':"fixture-password"}
    assert page.submits == 1 and page.remember
    page.goto.assert_called_once_with("https://www.hxpt.org/login", wait_until="load", timeout=2000)
    assert "other=" not in result.credential.cookie
    assert result.credential.headers["X-CSRF-Token"] == "fixture-csrf"
    assert result.credential.bearer_token is None
    assert guard.ensure_allowed.call_count == 2
    context.close.assert_called_once()


def test_totp_is_revealed_and_generated_just_before_native_submit(monkeypatch):
    adapter, request, page, _, _ = setup()
    request.credentials["twoFactorSecret"] = "fixture-secret"
    totp = Mock(return_value="012345")
    monkeypatch.setattr("app.site_login.hxpt.generate_totp", totp)
    assert adapter.login(request).success
    assert page.revealed and page.fills['input[inputmode="numeric"][maxlength="6"]'] == "012345"
    totp.assert_called_once_with("fixture-secret", minimum_validity_seconds=5)


@pytest.mark.parametrize("code", [2004, 2010, 2011, 1015, 2003])
def test_explicit_login_failures_are_not_retried_or_exported(code):
    adapter, request, page, context, _ = setup(code)
    result = adapter.login(request)
    assert not result.success and result.credential is None
    assert page.submits == 1
    page.evaluate.assert_not_called()
    assert "fixture-password" not in result.message
    context.close.assert_called_once()


def test_native_page_handles_its_pow_without_replaying_password_submission():
    adapter, request, page, _, _ = setup(2012)
    assert adapter.login(request).success
    assert page.submits == 1


@pytest.mark.parametrize("username,cookies", [("someone-else", True), ("fixture-user", False)])
def test_success_requires_matching_account_and_real_cookie(username, cookies):
    adapter, request, _, context, _ = setup(username=username, cookies=cookies)
    result = adapter.login(request)
    assert not result.success and result.credential is None
    context.close.assert_called_once()


@pytest.mark.parametrize("url", ["http://www.hxpt.org", "https://www.hxpt.org.evil.test/", "https://user@www.hxpt.org", "https://hxpt.org:444"])
def test_host_guard_rejects_invalid_login_destinations(url):
    with pytest.raises(ValueError): HxptLoginAdapter._build_origin(url, DEFINITION)
