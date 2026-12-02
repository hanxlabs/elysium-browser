"""HDVideo 原生登录、OCR 重试和凭据提交范围回归。"""

from unittest.mock import Mock

import pytest

from app.config import Settings
from app.models import SiteLoginRequest
from app.site_login.hdvideo import DEFINITION, HdvideoLoginAdapter
from app.site_login.service import SiteLoginService


# 根据 2026-12-02 原站无痕登录页保留的脱敏表单结构。
LOGIN_HTML = """
<form id="login-form" method="post" action="takelogin.php">
  <input type="hidden" name="secret" value="">
  <input name="username" autocomplete="username">
  <input name="password" type="password" class="password">
  <input name="two_step_code" placeholder="如有设置必须填写">
  <img class="nexus-captcha-image" alt="CAPTCHA"
       src="image.php?action=regimage&amp;imagehash=fixture-hash">
  <input name="imagestring"><input name="imagehash" type="hidden" value="fixture-hash">
  <input id="submit-btn" type="button" value="登录">
  <input type="reset" value="重置">
</form>
"""
HOME_HTML = """
<title>HDVIDEO :: 首页 - Powered by NexusPHP</title>
<a class="top-account-name User_Name" href="userdetails.php?id=123">tester</a>
<a class="top-account-menu-logout" href="logout.php">退出登录</a>
<div class="layui-layer"><iframe src="attendance.php"></iframe></div>
"""


def _fixture(monkeypatch, *, secret="", outcomes=(HOME_HTML,), action="takelogin.php"):
    context = Mock()
    page = context.new_page.return_value
    page.url = "https://hdvideo.top/login.php"
    page.content.return_value = LOGIN_HTML
    page.evaluate.side_effect = ("fixture-agent", "zh-CN")
    context.cookies.return_value = [
        {"name": "session", "value": "fixture-session", "domain": "hdvideo.top"},
        {"name": "unrelated", "value": "not-returned", "domain": "other.test"},
    ]
    form = Mock()
    form.count.return_value = 1
    form.first = form
    form.get_attribute.return_value = action
    page.locator.side_effect = {DEFINITION.form_selector: form}.__getitem__
    controls = {selector: Mock() for selector in (
        'input[name="username"]', 'input[type="password"]',
        'input[name="two_step_code"]', 'input[name="imagestring"]', '#submit-btn',
        HdvideoLoginAdapter._CAPTCHA_IMAGE_SELECTOR,
    )}
    form.locator.side_effect = controls.__getitem__
    controls[HdvideoLoginAdapter._CAPTCHA_IMAGE_SELECTOR].first.screenshot.return_value = b"fixture-image"
    recognizer = Mock()
    recognizer.recognize.return_value = "AB12"
    generate_code = Mock(return_value="012345")
    monkeypatch.setattr("app.site_login.shared.generate_totp", generate_code)
    results = iter(outcomes)

    def visit_login(*_args, **_kwargs):
        page.url = "https://hdvideo.top/login.php"
        page.content.return_value = LOGIN_HTML

    def submit():
        html = next(results)
        page.url = "https://hdvideo.top/index.php" if html == HOME_HTML else "https://hdvideo.top/takelogin.php"
        page.content.return_value = html

    page.goto.side_effect = visit_login
    controls['#submit-btn'].first.click.side_effect = submit
    guard = Mock()
    adapter = HdvideoLoginAdapter(Settings(), guard, recognizer, context_factory=lambda **_: context)
    request = SiteLoginRequest(
        request_id="fixture-hdvideo", site_key="hdvideo", account_id=1,
        site_url="https://hdvideo.top/",
        credentials={"username": "tester", "password": "fixture-password", "twoFactorSecret": secret},
    )
    return adapter, request, context, controls, recognizer, generate_code, guard


def test_hdvideo_registered_independently():
    service = SiteLoginService(Settings())
    adapter = next(item for item in service._adapters if item.supports(" HDVideo "))
    assert not adapter.supports("yinghuapt")


@pytest.mark.parametrize("address", (
    "http://hdvideo.top/", "https://hdvideo.top.evil.test/",
    "https://pt.yinghuapt.top/", "https://user:password@hdvideo.top/",
    "https://hdvideo.top:8443/",
))
def test_hdvideo_rejects_unapproved_credential_destinations(address):
    with pytest.raises(ValueError):
        HdvideoLoginAdapter._build_origin(address, DEFINITION)


@pytest.mark.parametrize("host", ("hdvideo.top", "hdvideo.one"))
def test_hdvideo_accepts_registered_https_origins(host):
    assert HdvideoLoginAdapter._build_origin(f"https://{host}/index.php", DEFINITION) == f"https://{host}"


@pytest.mark.parametrize("secret", ("JBSWY3DPEHPK3PXP", ""))
def test_hdvideo_uses_native_button_and_keeps_attendance_popup_out_of_login_result(monkeypatch, secret):
    adapter, request, context, controls, recognizer, generate_code, guard = _fixture(monkeypatch, secret=secret)
    result = adapter.login(request)

    assert result.success
    assert result.credential.cookie == "session=fixture-session"
    assert result.credential.headers["Referer"] == "https://hdvideo.top/"
    guard.ensure_allowed.assert_called_with("https://hdvideo.top/login.php")
    recognizer.recognize.assert_called_once_with(b"fixture-image")
    controls['input[name="username"]'].fill.assert_called_once_with("tester")
    controls['input[type="password"]'].fill.assert_called_once_with("fixture-password")
    controls['input[name="imagestring"]'].fill.assert_called_once_with("AB12")
    controls['#submit-btn'].first.click.assert_called_once()
    # Metadata reads only: the adapter must not synthesize or replace the native challenge.
    assert context.new_page.return_value.evaluate.call_count == 2
    if secret:
        generate_code.assert_called_once_with(secret, minimum_validity_seconds=5)
        controls['input[name="two_step_code"]'].fill.assert_called_once_with("012345")
    else:
        generate_code.assert_not_called()
        controls['input[name="two_step_code"]'].fill.assert_not_called()
    context.close.assert_called_once()


def test_hdvideo_retries_image_error_once(monkeypatch):
    adapter, request, context, controls, recognizer, _, _ = _fixture(
        monkeypatch, outcomes=("<h2>图片代码无效</h2>", HOME_HTML),
    )
    result = adapter.login(request)
    assert result.success
    assert recognizer.recognize.call_count == 2
    assert controls['#submit-btn'].first.click.call_count == 2
    context.close.assert_called_once()


def test_hdvideo_does_not_repeat_wrong_credentials(monkeypatch):
    adapter, request, context, controls, _, _, _ = _fixture(
        monkeypatch, outcomes=("<h2>用户名或密码不正确</h2>",),
    )
    result = adapter.login(request)
    assert not result.success
    assert "用户名或密码不正确" in result.message
    controls['#submit-btn'].first.click.assert_called_once()
    context.close.assert_called_once()


def test_hdvideo_checks_form_destination_before_filling_credentials(monkeypatch):
    adapter, request, context, controls, recognizer, _, _ = _fixture(
        monkeypatch, action="https://other.test/takelogin.php",
    )
    with pytest.raises(ValueError, match="表单提交地址无效"):
        adapter.login(request)
    controls['input[name="username"]'].fill.assert_not_called()
    controls['input[type="password"]'].fill.assert_not_called()
    recognizer.recognize.assert_not_called()
    context.close.assert_called_once()
