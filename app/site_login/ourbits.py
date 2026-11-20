"""OurBits 浏览器登录。"""

from app.site_login.shared import ConfiguredSiteLoginAdapter, SiteDefinition


DEFINITION = SiteDefinition(
    "ourbits",
    "OurBits",
    ("ourbits.club", "www.ourbits.club", "pt.ourhelp.club"),
    "ourbits.club",
    cloudflare_managed=True,
    two_factor_field="2fa_code",
    form_selector=(
        'form[action$="takelogin.php"][method="post" i]'
        ':has(input[name="username"]):has(input[type="password"])'
    ),
    submit_selector='input[type="submit"]',
)


class OurbitsLoginAdapter(ConfiguredSiteLoginAdapter):
    def __init__(self, settings, url_guard, recognizer=None, context_factory=None):
        super().__init__(settings, url_guard, DEFINITION, recognizer, context_factory)
