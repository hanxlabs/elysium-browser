"""Piggo must never fall back to the Browser gateway's former private API login."""

from unittest.mock import Mock

import pytest

from app.config import Settings
from app.models import SiteLoginRequest, SiteLoginResponse
from app.site_login.piggo import PiggoLoginAdapter
from app.site_login.service import SiteLoginService


def _request(site_key="piggo", site_url="https://piggo.me/"):
    return SiteLoginRequest(
        request_id="piggo-fixture", site_key=site_key, account_id=1, site_url=site_url,
        credentials={"username": "fixture-user", "password": "fixture-password"},
    )


def test_old_piggo_adapter_rejects_without_network_session_or_credentials_export():
    context_factory = Mock()
    guard = Mock()
    adapter = PiggoLoginAdapter(Settings(), guard, context_factory=context_factory)

    with pytest.raises(ValueError, match="仅支持 Execute 打开原站页面") as error:
        adapter.login(_request())

    assert "fixture-password" not in str(error.value)
    guard.ensure_allowed.assert_not_called()
    context_factory.assert_not_called()


def test_piggo_is_not_registered_as_a_browser_login_site():
    assert not any(adapter.supports("piggo") for adapter in SiteLoginService(Settings())._adapters)


@pytest.mark.parametrize("site_key,site_url", [
    ("PiGgO", "https://example.org/"),
    ("other", "https://piggo.me/"),
    ("other", "https://PIGGO.ME./login"),
    ("other", "https://api.piggo.me/v1/web/me"),
])
def test_login_service_rejects_piggo_identity_or_host_before_selecting_adapter(site_key, site_url):
    adapter = Mock()
    service = SiteLoginService(Settings(), adapters=[adapter])

    with pytest.raises(ValueError, match="仅支持 Execute 打开原站页面"):
        service.login(_request(site_key, site_url))

    adapter.supports.assert_not_called()
    adapter.login.assert_not_called()


@pytest.mark.parametrize("url", [
    "https://example.org/", "https://piggo.me.evil.example/", "https://notpiggo.me/",
])
def test_non_piggo_login_keeps_existing_adapter_dispatch(url):
    request = _request("other", url)
    result = SiteLoginResponse(
        request_id=request.request_id, site_key=request.site_key, success=True,
        message="fixture-success", duration_ms=0,
    )
    adapter = Mock()
    adapter.supports.return_value = True
    adapter.login.return_value = result

    assert SiteLoginService(Settings(), adapters=[adapter]).login(request) is result
    adapter.login.assert_called_once_with(request)
