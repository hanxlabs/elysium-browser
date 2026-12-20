"""PT GTK 原站表单、会话归属与重试回归。"""

from unittest.mock import Mock

import pytest

from app.config import Settings
from app.models import SiteLoginRequest
from app.site_login.ptgtk import DEFINITION, PtgtkLoginAdapter
from app.site_login.service import SiteLoginService


PRIMARY = "https://pt.gtkpw.xyz"
ALIAS = "https://pt.gtk.pw"
LOGIN = """
<form id="login-form" method="post" action="takelogin.php">
  <input type="hidden" name="secret" value="">
  <input name="username"><input name="password" type="password">
  <input name="two_step_code" inputmode="numeric" placeholder="如有设置必须填写">
  <img src="image.php?action=regimage&amp;imagehash=sample">
  <input name="imagestring"><input name="imagehash" type="hidden" value="sample">
  <input id="submit-btn" type="button" value="登录">
</form>
"""
HOME = '<div id="info_block"><a href="userdetails.php?id=10">sample-user</a><a href="logout.php">退出</a></div>'


def login_fixture(monkeypatch, *, initial_origin=PRIMARY, page_origin=PRIMARY,
                  results=(HOME,), action="takelogin.php", member_href="userdetails.php?id=10",
                  member_name="sample-user", secret="", password="sample-password"):
    context = Mock()
    page = context.new_page.return_value
    page.frames = []
    page.evaluate.side_effect = ("sample-agent", "zh-CN")
    context.cookies.return_value = [
        {"name": "session", "value": "sample-cookie", "domain": "pt.gtkpw.xyz"},
        {"name": "other", "value": "excluded", "domain": "outside.test"},
    ]
    form, member = Mock(), Mock()
    form.first, member.first = form, member
    form.count.return_value = member.count.return_value = 1
    form.get_attribute.return_value = action
    member.get_attribute.return_value = member_href
    member.text_content.return_value = member_name
    page.locator.side_effect = {DEFINITION.form_selector: form, PtgtkLoginAdapter._ACCOUNT_LINK: member}.__getitem__
    controls = {selector: Mock() for selector in (
        'input[name="username"]', 'input[type="password"]', 'input[name="imagestring"]',
        'input[name="two_step_code"]', PtgtkLoginAdapter._CAPTCHA_IMAGE_SELECTOR, '#submit-btn',
    )}
    form.locator.side_effect = controls.__getitem__
    controls[PtgtkLoginAdapter._CAPTCHA_IMAGE_SELECTOR].first.screenshot.return_value = b"sample-image"
    recognizer = Mock()
    recognizer.recognize.return_value = "AB12"
    generate_totp = Mock(return_value="012345")
    monkeypatch.setattr("app.site_login.shared.generate_totp", generate_totp)
    remaining = iter(results)

    def navigate(url, **kwargs):
        assert url == initial_origin + "/login.php"
        page.url = page_origin + "/login.php"
        page.content.return_value = LOGIN

    def submit():
        page.content.return_value = next(remaining)
        page.url = page_origin + ("/index.php" if page.content.return_value == HOME else "/takelogin.php")

    page.goto.side_effect = navigate
    controls['#submit-btn'].first.click.side_effect = submit
    guard = Mock()
    adapter = PtgtkLoginAdapter(Settings(), guard, recognizer, context_factory=lambda **_: context)
    request = SiteLoginRequest(
        request_id="sample-gtk", site_key="ptgtk", account_id=1, site_url=initial_origin,
        credentials={"username": "sample-user", "password": password, "twoFactorSecret": secret},
    )
    return adapter, request, context, controls, recognizer, generate_totp, guard


def test_ptgtk_registered_under_the_site_key():
    service = SiteLoginService(Settings())
    adapter = next(item for item in service._adapters if item.supports("PTGTK"))
    assert isinstance(adapter, PtgtkLoginAdapter)


@pytest.mark.parametrize("address", (
    "http://pt.gtkpw.xyz/", "https://pt.gtkpw.xyz.outside.test/", "https://pt.gtkpw.xyz:8443/",
    "https://user@pt.gtk.pw/",
))
def test_ptgtk_rejects_other_origins(address):
    with pytest.raises(ValueError, match="站点地址无效"):
        PtgtkLoginAdapter._build_origin(address, DEFINITION)


@pytest.mark.parametrize("initial_origin, secret", ((PRIMARY, ""), (ALIAS, "JBSWY3DPEHPK3PXP")))
def test_ptgtk_clicks_the_native_button_and_returns_verified_cookie(monkeypatch, initial_origin, secret):
    adapter, request, context, controls, recognizer, generate_totp, guard = login_fixture(
        monkeypatch, initial_origin=initial_origin, secret=secret,
    )
    result = adapter.login(request)

    assert result.success
    assert result.credential.cookie == "session=sample-cookie"
    assert result.credential.headers["Referer"] == PRIMARY + "/"
    context.cookies.assert_called_once_with(PRIMARY)
    guard.ensure_allowed.assert_called_once_with(initial_origin + "/login.php")
    recognizer.recognize.assert_called_once_with(b"sample-image")
    controls['input[name="username"]'].fill.assert_called_once_with("sample-user")
    controls['input[type="password"]'].fill.assert_called_once_with("sample-password")
    controls['input[name="imagestring"]'].fill.assert_called_once_with("AB12")
    controls['#submit-btn'].first.click.assert_called_once()
    assert context.new_page.return_value.evaluate.call_count == 2
    if secret:
        generate_totp.assert_called_once_with(secret, minimum_validity_seconds=5)
        controls['input[name="two_step_code"]'].fill.assert_called_once_with("012345")
    else:
        generate_totp.assert_not_called()
        controls['input[name="two_step_code"]'].fill.assert_not_called()
    context.close.assert_called_once()


@pytest.mark.parametrize("action", (ALIAS + "/takelogin.php", "https://outside.test/takelogin.php", "/other.php"))
def test_ptgtk_checks_form_action_before_reading_or_filling(monkeypatch, action):
    adapter, request, context, controls, recognizer, _, _ = login_fixture(monkeypatch, action=action)
    with pytest.raises(ValueError, match="表单提交地址无效"):
        adapter.login(request)
    controls['input[type="password"]'].fill.assert_not_called()
    recognizer.recognize.assert_not_called()
    context.close.assert_called_once()


@pytest.mark.parametrize("member_href, member_name", (
    ("userdetails.php?id=10", "another-account"), (ALIAS + "/userdetails.php?id=10", "sample-user"),
    ("userdetails.php?id=10&id=11", "sample-user"),
))
def test_ptgtk_never_exports_an_unverified_account(monkeypatch, member_href, member_name):
    adapter, request, context, _, _, _, _ = login_fixture(
        monkeypatch, member_href=member_href, member_name=member_name,
    )
    assert not adapter.login(request).success
    context.cookies.assert_not_called()
    context.close.assert_called_once()


@pytest.mark.parametrize("error, message", (
    ("用户名或密码不正确", "用户名或密码不正确"), ("两步验证码错误", "2FA验证码错误"),
))
def test_ptgtk_does_not_retry_a_credential_error(monkeypatch, error, message):
    adapter, request, context, controls, _, _, _ = login_fixture(
        monkeypatch, results=(f"<h2>{error}</h2>",),
    )
    result = adapter.login(request)
    assert not result.success and message in result.message
    controls['#submit-btn'].first.click.assert_called_once()
    context.close.assert_called_once()


def test_ptgtk_retries_a_rejected_image_once(monkeypatch):
    adapter, request, context, controls, recognizer, _, _ = login_fixture(
        monkeypatch, results=("<h2>图片代码无效</h2>", HOME),
    )
    assert adapter.login(request).success
    assert recognizer.recognize.call_count == controls['#submit-btn'].first.click.call_count == 2
    context.close.assert_called_once()


def test_ptgtk_without_password_does_not_start_browser(monkeypatch):
    adapter, request, context, _, _, _, guard = login_fixture(monkeypatch, password="")
    result = adapter.login(request)
    assert not result.success and "需要账号和密码" in result.message
    context.new_page.assert_not_called()
    guard.ensure_allowed.assert_not_called()
