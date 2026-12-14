"""Kelu 图片验证码与可选两步验证登录。"""

from dataclasses import replace

from app.site_login.shared import ConfiguredSiteLoginAdapter, SiteDefinition

_LEGACY_HOSTS = ("our.kelu.one",)


DEFINITION = SiteDefinition(
    "kelu",
    "Kelu",
    ("our.kelu.ovh",),
    "our.kelu.ovh",
    image_captcha=True,
    two_factor_field="two_step_code",
    form_selector='#login-form[action$="takelogin.php"][method="post"]',
    submit_selector="#submit-btn",
)


class KeluLoginAdapter(ConfiguredSiteLoginAdapter):
    def __init__(self, settings, url_guard, recognizer=None, context_factory=None):
        super().__init__(settings, url_guard, DEFINITION, recognizer, context_factory)

    @staticmethod
    def _build_origin(site_url: str, definition: SiteDefinition) -> str:
        # Validate saved legacy URLs before moving login to the current host.
        ConfiguredSiteLoginAdapter._build_origin(
            site_url, replace(definition, hosts=(*definition.hosts, *_LEGACY_HOSTS)),
        )
        return f"https://{definition.default_host}"
