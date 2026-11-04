"""旧 Piggo 登录适配器的拒绝入口，不再创建会话或调用私有接口。"""

from collections.abc import Callable

from app.config import Settings
from app.models import SiteLoginRequest, SiteLoginResponse
from app.security import OutboundUrlGuard
from app.site_login.base import SiteLoginAdapter
from app.site_policy import PIGGO_EXECUTE_ONLY_MESSAGE


class PiggoLoginAdapter(SiteLoginAdapter):
    """保留旧导入兼容性，实际操作必须交给 Execute 原站页面。"""

    def __init__(
        self,
        settings: Settings,
        url_guard: OutboundUrlGuard,
        recognizer: object | None = None,
        context_factory: Callable[..., object] | None = None,
    ):
        pass

    def supports(self, site_key: str) -> bool:
        return site_key.strip().lower() == "piggo"

    def login(self, request: SiteLoginRequest) -> SiteLoginResponse:
        raise ValueError(PIGGO_EXECUTE_ONLY_MESSAGE)
