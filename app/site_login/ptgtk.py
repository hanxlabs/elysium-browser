"""PT GTK 原站表单登录。"""

import re
from unicodedata import normalize
from urllib.parse import parse_qs, urljoin, urlsplit

from app.models import SiteLoginRequest, SiteLoginResponse
from app.site_login.shared import ConfiguredSiteLoginAdapter, SiteDefinition


DEFINITION = SiteDefinition(
    "ptgtk", "PT GTK", ("pt.gtkpw.xyz", "pt.gtk.pw"), "pt.gtkpw.xyz",
    image_captcha=True,
    challenge=True,
    two_factor_field="two_step_code",
    form_selector='form#login-form[action="takelogin.php"][method="post" i]',
    submit_selector="#submit-btn",
)


class PtgtkLoginAdapter(ConfiguredSiteLoginAdapter):
    _CAPTCHA_IMAGE_SELECTOR = 'img[src*="image.php"][src*="action=regimage"]'
    _ACCOUNT_LINK = '#info_block a[href*="userdetails.php?id="]'

    def __init__(self, settings, url_guard, recognizer=None, context_factory=None):
        super().__init__(settings, url_guard, DEFINITION, recognizer, context_factory)

    @staticmethod
    def _ensure_form_action(
        action: str | None, page_url: str, _expected_origin: str, definition: SiteDefinition,
    ) -> None:
        page_origin = ConfiguredSiteLoginAdapter._build_origin(page_url, definition)
        target = urlsplit(urljoin(page_url, action or ""))
        if (
            target.scheme != "https" or target.port not in {None, 443}
            or target.username is not None or target.password is not None
            or f"https://{target.hostname}" != page_origin
            or target.path != "/takelogin.php" or target.query or target.fragment
        ):
            raise ValueError(f"{definition.label}登录表单提交地址无效")

    def _success(
        self, request: SiteLoginRequest, started_at: float, page: object, context: object,
        site_origin: str, definition: SiteDefinition,
    ) -> SiteLoginResponse:
        # The legacy host can redirect to the canonical domain. The account and
        # resulting cookie must both come from the same authenticated page.
        site_origin = self._build_origin(page.url, definition)
        member = page.locator(self._ACCOUNT_LINK).first
        if member.count() != 1:
            return self._failure(request, started_at, "PT GTK 登录后无法确认站点账号")
        profile = urlsplit(urljoin(page.url, member.get_attribute("href") or ""))
        ids = parse_qs(profile.query, keep_blank_values=True).get("id", [])
        if (
            profile.scheme != "https" or profile.port not in {None, 443}
            or profile.username is not None or profile.password is not None
            or f"https://{profile.hostname}" != site_origin
            or profile.path != "/userdetails.php" or len(ids) != 1 or not re.fullmatch(r"[0-9]+", ids[0])
        ):
            return self._failure(request, started_at, "PT GTK 登录后无法确认站点账号")
        actual = normalize("NFKC", (member.text_content() or "").strip()).casefold()
        expected = normalize("NFKC", request.credentials.get("username", "").strip()).casefold()
        if actual != expected:
            return self._failure(request, started_at, "PT GTK 登录账号与配置不一致")
        return super()._success(request, started_at, page, context, site_origin, definition)
