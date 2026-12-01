"""樱花原生 challenge 按钮、图片验证码、可选 TOTP 与地址限制。"""

from unittest.mock import Mock

import pytest

from app.config import Settings
from app.models import SiteLoginRequest
from app.site_login.service import SiteLoginService
from app.site_login.yinghuapt import DEFINITION, YinghuaPtLoginAdapter


def test_yinghua_is_registered_separately_from_the_other_sakura_tracker():
    service = SiteLoginService(Settings())
    assert any(adapter.supports("yinghuapt") for adapter in service._adapters)
    assert not YinghuaPtLoginAdapter(Settings(), Mock()).supports("yinguskg")


@pytest.mark.parametrize("address", (
    "http://pt.yinghuapt.top/",
    "https://pt.yinghuapt.top.evil.test/",
    "https://pt.ying.us.kg/",
    "https://user:password@pt.yinghuapt.top/",
    "https://pt.yinghuapt.top:8443/",
))
def test_yinghua_rejects_noncanonical_credential_destinations(address):
    with pytest.raises(ValueError):
        YinghuaPtLoginAdapter._build_origin(address, DEFINITION)


@pytest.mark.parametrize("secret", ("JBSWY3DPEHPK3PXP", ""))
def test_yinghua_uses_ocr_and_the_native_password_button(monkeypatch, secret):
    context = Mock()
    page = context.new_page.return_value
    page.url = "https://pt.yinghuapt.top/login.php"
    page.content.return_value = """
    <form id="login-form" method="post" action="takelogin.php">
      <input name="username"><input type="password" class="password">
      <input name="two_step_code"><input name="imagestring">
      <input name="imagehash" type="hidden" value="native-hash">
      <img alt="CAPTCHA" src="image.php?action=regimage">
      <input type="hidden" name="response"><input id="submit-btn" type="button" value="登录">
      <button id="passkey_login" type="button">通行密钥</button>
    </form>
    """
    page.evaluate.side_effect = ("fixture-agent", "zh-CN")
    context.cookies.return_value = [
        {"name": "session", "value": "fixture-session", "domain": "pt.yinghuapt.top"},
    ]
    form = Mock()
    form.count.return_value = 1
    form.first = form
    form.get_attribute.return_value = "takelogin.php"
    page.locator.side_effect = {DEFINITION.form_selector: form}.__getitem__
    controls = {
        'input[name="username"]': Mock(),
        'input[type="password"]': Mock(),
        'input[name="two_step_code"]': Mock(),
        'input[name="imagestring"]': Mock(),
        '#submit-btn': Mock(),
        YinghuaPtLoginAdapter._CAPTCHA_IMAGE_SELECTOR: Mock(),
    }
    form.locator.side_effect = controls.__getitem__
    image = controls[YinghuaPtLoginAdapter._CAPTCHA_IMAGE_SELECTOR].first
    image.screenshot.return_value = b"fixture-image"
    recognizer = Mock()
    recognizer.recognize.return_value = "AB12"
    generate_code = Mock(return_value="012345")
    monkeypatch.setattr("app.site_login.shared.generate_totp", generate_code)

    def finish_login():
        page.url = "https://pt.yinghuapt.top/index.php"
        page.content.return_value = '<a href="logout.php">退出</a>'

    controls["#submit-btn"].first.click.side_effect = finish_login
    guard = Mock()
    adapter = YinghuaPtLoginAdapter(Settings(), guard, recognizer, context_factory=lambda **_: context)
    result = adapter.login(SiteLoginRequest(
        request_id="fixture-yinghua",
        site_key="yinghuapt",
        account_id=1,
        site_url="https://pt.yinghuapt.top/",
        credentials={"username": "tester", "password": "fixture-password", "twoFactorSecret": secret},
    ))

    assert result.success
    assert result.credential.cookie == "session=fixture-session"
    guard.ensure_allowed.assert_called_with("https://pt.yinghuapt.top/login.php")
    recognizer.recognize.assert_called_once_with(b"fixture-image")
    controls['input[name="username"]'].fill.assert_called_once_with("tester")
    controls['input[type="password"]'].fill.assert_called_once_with("fixture-password")
    controls['input[name="imagestring"]'].fill.assert_called_once_with("AB12")
    controls["#submit-btn"].first.click.assert_called_once()
    if secret:
        generate_code.assert_called_once_with(secret, minimum_validity_seconds=5)
        controls['input[name="two_step_code"]'].fill.assert_called_once_with("012345")
    else:
        generate_code.assert_not_called()
        controls['input[name="two_step_code"]'].fill.assert_not_called()
    context.close.assert_called_once()
