"""樱花 NexusPHP 图片验证码与可选 TOTP 登录。"""

from app.site_login.shared import ConfiguredSiteLoginAdapter, SiteDefinition


DEFINITION = SiteDefinition(
    "yinghuapt", "樱花", ("pt.yinghuapt.top",), "pt.yinghuapt.top",
    image_captcha=True,
    challenge=True,
    two_factor_field="two_step_code",
    form_selector='#login-form[action$="takelogin.php"][method="post"]',
    submit_selector="#submit-btn",
)


class YinghuaPtLoginAdapter(ConfiguredSiteLoginAdapter):
    def __init__(self, settings, url_guard, recognizer=None, context_factory=None):
        super().__init__(settings, url_guard, DEFINITION, recognizer, context_factory)
