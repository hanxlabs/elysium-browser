"""站点执行通道限制，必须在解析 DNS 或创建浏览器会话前检查。"""

from urllib.parse import urlsplit


PIGGO_EXECUTE_ONLY_MESSAGE = (
    "猪猪仅支持 Execute 打开原站页面完成登录、资料刷新、种子检索和签到；"
    "Browser 网关不支持该站点。"
)


def ensure_browser_site_supported(site_key: str, url: str) -> None:
    """同时检查站点标识和域名，防止旧任务或错误站点标识走回直连通道。"""
    hostname = (urlsplit(url).hostname or "").lower().rstrip(".")
    if site_key.strip().lower() == "piggo" or hostname == "piggo.me" or hostname.endswith(".piggo.me"):
        raise ValueError(PIGGO_EXECUTE_ONLY_MESSAGE)
