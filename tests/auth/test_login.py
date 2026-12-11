from typing import Optional
from unittest.mock import AsyncMock, patch
from urllib.parse import parse_qs, urlparse

import pytest
from fastapi import Request, Response

from tests.utilities import (
    TEST_LOGIN_STATE_SECRET,
    assert_authorize_query_params,
    assert_no_login_cookies,
    assert_redirect_no_cache,
    assert_single_login_cookie_valid,
    create_mock_request,
)
from wristband.fastapi_auth.auth import WristbandAuth
from wristband.fastapi_auth.models import AuthConfig, LoginConfig, LoginState, OAuthAuthorizeUrlConfig


class TestWristbandAuthLogin:
    """Test cases for login method."""

    def setup_method(self) -> None:
        """Set up test fixtures."""
        self.auth_config = AuthConfig(
            application_authorization_requests_enabled=False,
            client_id="test_client_id",
            client_secret="test_client_secret",
            login_state_secret=TEST_LOGIN_STATE_SECRET,
            login_url="https://auth.example.com/login",
            redirect_uri="https://app.example.com/callback",
            wristband_application_vanity_domain="auth.example.com",
            scopes=["openid", "offline_access", "email"],
            token_expiration_buffer=60,
        )
        self.wristband_auth = WristbandAuth(self.auth_config)

    @pytest.mark.asyncio
    async def test_login_with_no_tenant_info_redirects_to_app_login(self) -> None:
        """Test login redirects to app-level login when no tenant info is available."""
        request = create_mock_request("/login")

        # Mock all the config resolver methods
        with (
            patch.object(
                self.wristband_auth._config_resolver, "get_custom_application_login_page_url", new_callable=AsyncMock
            ) as mock_custom_url,
            patch.object(
                self.wristband_auth._config_resolver, "get_is_application_custom_domain_active", new_callable=AsyncMock
            ) as mock_custom_domain,
            patch.object(
                self.wristband_auth._config_resolver, "get_parse_tenant_from_root_domain", new_callable=AsyncMock
            ) as mock_parse_tenant,
        ):

            mock_custom_url.return_value = None
            mock_custom_domain.return_value = False
            mock_parse_tenant.return_value = ""

            response = await self.wristband_auth.login(request)

            expected_url = (
                f"https://{self.auth_config.wristband_application_vanity_domain}/login"
                f"?client_id={self.auth_config.client_id}"
            )
            _, query_params = assert_redirect_no_cache(response, expected_url)
            assert query_params["client_id"] == [self.auth_config.client_id]

            # Ensure exactly 1 query parameter and no login cookies
            assert len(query_params) == 1, f"Expected exactly 1 query parameter, found {len(query_params)}"
            assert_no_login_cookies(response)

    @pytest.mark.asyncio
    async def test_login_with_custom_application_login_page_url(self) -> None:
        """Test login uses custom application login page URL when configured and no tenant info available."""
        custom_url = "https://custom.example.com/login"
        request = create_mock_request("/login")

        # Mock all the config resolver methods
        with (
            patch.object(
                self.wristband_auth._config_resolver, "get_custom_application_login_page_url", new_callable=AsyncMock
            ) as mock_custom_url,
            patch.object(
                self.wristband_auth._config_resolver, "get_is_application_custom_domain_active", new_callable=AsyncMock
            ) as mock_custom_domain,
            patch.object(
                self.wristband_auth._config_resolver, "get_parse_tenant_from_root_domain", new_callable=AsyncMock
            ) as mock_parse_tenant,
        ):

            mock_custom_url.return_value = custom_url
            mock_custom_domain.return_value = False
            mock_parse_tenant.return_value = ""

            response = await self.wristband_auth.login(request)

            expected_url = f"{custom_url}?client_id={self.auth_config.client_id}"
            _, query_params = assert_redirect_no_cache(response, expected_url)
            assert query_params["client_id"] == [self.auth_config.client_id]

            # Ensure exactly 1 query parameter and no login cookies
            assert len(query_params) == 1, f"Expected exactly 1 query parameter, found {len(query_params)}"
            assert_no_login_cookies(response)

    @pytest.mark.asyncio
    async def test_login_with_tenant_name_query_creates_oauth_url(self) -> None:
        """Test login creates full OAuth URL when tenant name is available."""
        request = create_mock_request("/login", query_params={"tenant_name": "test-tenant"})

        # Mock all the config resolver methods
        with (
            patch.object(
                self.wristband_auth._config_resolver, "get_custom_application_login_page_url", new_callable=AsyncMock
            ) as mock_custom_url,
            patch.object(
                self.wristband_auth._config_resolver, "get_is_application_custom_domain_active", new_callable=AsyncMock
            ) as mock_custom_domain,
            patch.object(
                self.wristband_auth._config_resolver, "get_parse_tenant_from_root_domain", new_callable=AsyncMock
            ) as mock_parse_tenant,
            patch.object(
                self.wristband_auth._config_resolver, "get_redirect_uri", new_callable=AsyncMock
            ) as mock_redirect_uri,
            patch("time.time", return_value=1640995200),
        ):

            mock_custom_url.return_value = None
            mock_custom_domain.return_value = False
            mock_parse_tenant.return_value = ""
            mock_redirect_uri.return_value = "https://app.example.com/callback"

            response = await self.wristband_auth.login(request)

            expected_url = "https://test-tenant-auth.example.com/api/v1/oauth2/authorize"
            _, query_params = assert_redirect_no_cache(response, expected_url)

            assert_authorize_query_params(query_params, "test_client_id", "https://app.example.com/callback")

            # Validate login state cookie is set properly
            assert_single_login_cookie_valid(response)

    @pytest.mark.asyncio
    async def test_login_with_login_config_custom_state(self) -> None:
        """Test login passes custom state from LoginConfig."""
        request = create_mock_request("/login", query_params={"tenant_name": "test-tenant"})
        custom_state = {"user_preference": "dark_mode"}
        login_config = LoginConfig(custom_state=custom_state)

        # Mock all the config resolver methods
        with (
            patch.object(
                self.wristband_auth._config_resolver, "get_custom_application_login_page_url", new_callable=AsyncMock
            ) as mock_custom_url,
            patch.object(
                self.wristband_auth._config_resolver, "get_is_application_custom_domain_active", new_callable=AsyncMock
            ) as mock_custom_domain,
            patch.object(
                self.wristband_auth._config_resolver, "get_parse_tenant_from_root_domain", new_callable=AsyncMock
            ) as mock_parse_tenant,
            patch.object(
                self.wristband_auth._config_resolver, "get_redirect_uri", new_callable=AsyncMock
            ) as mock_redirect_uri,
            patch("time.time", return_value=1640995200),
        ):

            mock_custom_url.return_value = None
            mock_custom_domain.return_value = False
            mock_parse_tenant.return_value = ""
            mock_redirect_uri.return_value = "https://app.example.com/callback"

            response = await self.wristband_auth.login(request, login_config)

            expected_url = "https://test-tenant-auth.example.com/api/v1/oauth2/authorize"
            _, query_params = assert_redirect_no_cache(response, expected_url)

            assert_authorize_query_params(query_params, "test_client_id", "https://app.example.com/callback")

            # Validate login state cookie is set and decrypt to check custom state
            _, cookie_value = assert_single_login_cookie_valid(response)

            login_state = self.wristband_auth._decrypt_login_state(cookie_value)
            assert login_state is not None, "Login state cookie could not be decrypted"
            assert login_state.custom_state
            assert login_state.custom_state["user_preference"] == "dark_mode"

    @pytest.mark.asyncio
    async def test_login_with_login_config_return_url(self) -> None:
        """Test login passes return_url from LoginConfig, taking precedence over query param."""
        request = create_mock_request(
            "/login", query_params={"tenant_name": "test-tenant", "return_url": "https://app.example.com/from-query"}
        )
        config_return_url = "https://app.example.com/from-config"
        login_config = LoginConfig(return_url=config_return_url)

        # Mock all the config resolver methods
        with (
            patch.object(
                self.wristband_auth._config_resolver, "get_custom_application_login_page_url", new_callable=AsyncMock
            ) as mock_custom_url,
            patch.object(
                self.wristband_auth._config_resolver, "get_is_application_custom_domain_active", new_callable=AsyncMock
            ) as mock_custom_domain,
            patch.object(
                self.wristband_auth._config_resolver, "get_parse_tenant_from_root_domain", new_callable=AsyncMock
            ) as mock_parse_tenant,
            patch.object(
                self.wristband_auth._config_resolver, "get_redirect_uri", new_callable=AsyncMock
            ) as mock_redirect_uri,
            patch("time.time", return_value=1640995200),
        ):

            mock_custom_url.return_value = None
            mock_custom_domain.return_value = False
            mock_parse_tenant.return_value = ""
            mock_redirect_uri.return_value = "https://app.example.com/callback"

            response = await self.wristband_auth.login(request, login_config)

            expected_url = "https://test-tenant-auth.example.com/api/v1/oauth2/authorize"
            _, query_params = assert_redirect_no_cache(response, expected_url)

            assert_authorize_query_params(query_params, "test_client_id", "https://app.example.com/callback")

            # Validate login state cookie is set and decrypt to check return_url
            _, cookie_value = assert_single_login_cookie_valid(response)

            login_state = self.wristband_auth._decrypt_login_state(cookie_value)
            assert login_state is not None, "Login state cookie could not be decrypted"
            # LoginConfig return_url should take precedence over query param
            assert login_state.return_url == config_return_url

    @pytest.mark.asyncio
    async def test_login_return_url_query_param_fallback(self) -> None:
        """Test login uses return_url from query param when LoginConfig doesn't specify one."""
        query_return_url = "https://app.example.com/from-query"
        request = create_mock_request(
            "/login", query_params={"tenant_name": "test-tenant", "return_url": query_return_url}
        )
        login_config = LoginConfig()  # No return_url specified

        # Mock all the config resolver methods
        with (
            patch.object(
                self.wristband_auth._config_resolver, "get_custom_application_login_page_url", new_callable=AsyncMock
            ) as mock_custom_url,
            patch.object(
                self.wristband_auth._config_resolver, "get_is_application_custom_domain_active", new_callable=AsyncMock
            ) as mock_custom_domain,
            patch.object(
                self.wristband_auth._config_resolver, "get_parse_tenant_from_root_domain", new_callable=AsyncMock
            ) as mock_parse_tenant,
            patch.object(
                self.wristband_auth._config_resolver, "get_redirect_uri", new_callable=AsyncMock
            ) as mock_redirect_uri,
            patch("time.time", return_value=1640995200),
        ):

            mock_custom_url.return_value = None
            mock_custom_domain.return_value = False
            mock_parse_tenant.return_value = ""
            mock_redirect_uri.return_value = "https://app.example.com/callback"

            response = await self.wristband_auth.login(request, login_config)

            expected_url = "https://test-tenant-auth.example.com/api/v1/oauth2/authorize"
            _, query_params = assert_redirect_no_cache(response, expected_url)

            assert_authorize_query_params(query_params, "test_client_id", "https://app.example.com/callback")

            # Validate login state cookie is set and decrypt to check return_url
            _, cookie_value = assert_single_login_cookie_valid(response)

            login_state = self.wristband_auth._decrypt_login_state(cookie_value)
            assert login_state is not None, "Login state cookie could not be decrypted"
            # Should fall back to query param value
            assert login_state.return_url == query_return_url

    @pytest.mark.asyncio
    async def test_login_no_return_url_specified(self) -> None:
        """Test login handles case where no return_url is specified anywhere."""
        request = create_mock_request("/login", query_params={"tenant_name": "test-tenant"})
        login_config = LoginConfig()  # No return_url specified

        # Mock all the config resolver methods
        with (
            patch.object(
                self.wristband_auth._config_resolver, "get_custom_application_login_page_url", new_callable=AsyncMock
            ) as mock_custom_url,
            patch.object(
                self.wristband_auth._config_resolver, "get_is_application_custom_domain_active", new_callable=AsyncMock
            ) as mock_custom_domain,
            patch.object(
                self.wristband_auth._config_resolver, "get_parse_tenant_from_root_domain", new_callable=AsyncMock
            ) as mock_parse_tenant,
            patch.object(
                self.wristband_auth._config_resolver, "get_redirect_uri", new_callable=AsyncMock
            ) as mock_redirect_uri,
            patch("time.time", return_value=1640995200),
        ):

            mock_custom_url.return_value = None
            mock_custom_domain.return_value = False
            mock_parse_tenant.return_value = ""
            mock_redirect_uri.return_value = "https://app.example.com/callback"

            response = await self.wristband_auth.login(request, login_config)

            expected_url = "https://test-tenant-auth.example.com/api/v1/oauth2/authorize"
            _, query_params = assert_redirect_no_cache(response, expected_url)

            assert_authorize_query_params(query_params, "test_client_id", "https://app.example.com/callback")

            # Validate login state cookie is set and decrypt to check return_url
            _, cookie_value = assert_single_login_cookie_valid(response)

            login_state = self.wristband_auth._decrypt_login_state(cookie_value)
            assert login_state is not None, "Login state cookie could not be decrypted"
            # Should be None when not specified anywhere
            assert login_state.return_url is None

    @pytest.mark.asyncio
    async def test_login_with_login_config_combined_options(self) -> None:
        """Test login with both custom_state and return_url in LoginConfig."""
        request = create_mock_request("/login", query_params={"tenant_name": "test-tenant"})
        custom_state = {"theme": "dark", "lang": "en"}
        return_url = "https://app.example.com/dashboard"
        login_config = LoginConfig(custom_state=custom_state, return_url=return_url)

        # Mock all the config resolver methods
        with (
            patch.object(
                self.wristband_auth._config_resolver, "get_custom_application_login_page_url", new_callable=AsyncMock
            ) as mock_custom_url,
            patch.object(
                self.wristband_auth._config_resolver, "get_is_application_custom_domain_active", new_callable=AsyncMock
            ) as mock_custom_domain,
            patch.object(
                self.wristband_auth._config_resolver, "get_parse_tenant_from_root_domain", new_callable=AsyncMock
            ) as mock_parse_tenant,
            patch.object(
                self.wristband_auth._config_resolver, "get_redirect_uri", new_callable=AsyncMock
            ) as mock_redirect_uri,
            patch("time.time", return_value=1640995200),
        ):

            mock_custom_url.return_value = None
            mock_custom_domain.return_value = False
            mock_parse_tenant.return_value = ""
            mock_redirect_uri.return_value = "https://app.example.com/callback"

            response = await self.wristband_auth.login(request, login_config)

            expected_url = "https://test-tenant-auth.example.com/api/v1/oauth2/authorize"
            _, query_params = assert_redirect_no_cache(response, expected_url)

            assert_authorize_query_params(query_params, "test_client_id", "https://app.example.com/callback")

            # Validate login state cookie is set and decrypt to check both values
            _, cookie_value = assert_single_login_cookie_valid(response)

            login_state = self.wristband_auth._decrypt_login_state(cookie_value)
            assert login_state is not None, "Login state cookie could not be decrypted"
            assert login_state.custom_state == custom_state
            assert login_state.return_url == return_url

    @pytest.mark.asyncio
    async def test_login_with_tenant_custom_domain_param(self) -> None:
        """01: Test login uses tenant custom domain from params as top priority."""
        request = create_mock_request(
            "/login", query_params={"tenant_name": "tenantA", "tenant_custom_domain": "tenantA.custom.com"}
        )
        login_config = LoginConfig(
            default_tenant_name="default-tenant",
            default_tenant_custom_domain="default.custom.com",
        )

        # Mock all the config resolver methods
        with (
            patch.object(
                self.wristband_auth._config_resolver, "get_custom_application_login_page_url", new_callable=AsyncMock
            ) as mock_custom_url,
            patch.object(
                self.wristband_auth._config_resolver, "get_is_application_custom_domain_active", new_callable=AsyncMock
            ) as mock_custom_domain,
            patch.object(
                self.wristband_auth._config_resolver, "get_parse_tenant_from_root_domain", new_callable=AsyncMock
            ) as mock_parse_tenant,
            patch.object(
                self.wristband_auth._config_resolver, "get_redirect_uri", new_callable=AsyncMock
            ) as mock_redirect_uri,
            patch.object(
                self.wristband_auth._wristband_api, "validate_tenant_custom_domain", new_callable=AsyncMock
            ) as mock_validate_domain,
            patch("time.time", return_value=1640995200),
        ):

            mock_custom_url.return_value = None
            mock_custom_domain.return_value = False
            mock_parse_tenant.return_value = ""
            mock_redirect_uri.return_value = "https://app.example.com/callback"
            mock_validate_domain.return_value = True

            response = await self.wristband_auth.login(request, login_config)

            mock_validate_domain.assert_called_once_with("tenantA.custom.com")

            expected_url = "https://tenantA.custom.com/api/v1/oauth2/authorize"
            _, query_params = assert_redirect_no_cache(response, expected_url)

            assert_authorize_query_params(query_params, "test_client_id", "https://app.example.com/callback")

            # Validate login state cookie is set
            assert_single_login_cookie_valid(response)

    @pytest.mark.asyncio
    async def test_login_with_tenant_subdomain(self) -> None:
        """02a: Test login uses tenant subdomain as 2nd top priority."""
        temp_config = AuthConfig(
            application_authorization_requests_enabled=False,
            client_id="test_client_id",
            client_secret="test_client_secret",
            login_state_secret=TEST_LOGIN_STATE_SECRET,
            login_url="https://{tenant_name}.auth.example.com/login",
            redirect_uri="https://{tenant_name}.app.example.com/callback",
            wristband_application_vanity_domain="auth.example.com",
            scopes=["openid", "email"],
        )
        temp_wristband_auth = WristbandAuth(temp_config)

        request = create_mock_request("/login", query_params={"tenant_name": "tenantA"}, host="sub.custom.com")
        login_config = LoginConfig(
            default_tenant_name="default-tenant",
            default_tenant_custom_domain="default.custom.com",
        )

        # Mock all the config resolver methods for the temp auth instance
        with (
            patch.object(
                temp_wristband_auth._config_resolver, "get_custom_application_login_page_url", new_callable=AsyncMock
            ) as mock_custom_url,
            patch.object(
                temp_wristband_auth._config_resolver, "get_is_application_custom_domain_active", new_callable=AsyncMock
            ) as mock_custom_domain,
            patch.object(
                temp_wristband_auth._config_resolver, "get_parse_tenant_from_root_domain", new_callable=AsyncMock
            ) as mock_parse_tenant,
            patch.object(
                temp_wristband_auth._config_resolver, "get_redirect_uri", new_callable=AsyncMock
            ) as mock_redirect_uri,
            patch("time.time", return_value=1640995200),
        ):

            mock_custom_url.return_value = None
            mock_custom_domain.return_value = False
            mock_parse_tenant.return_value = "custom.com"
            mock_redirect_uri.return_value = "https://{tenant_name}.app.example.com/callback"

            response = await temp_wristband_auth.login(request, login_config)

            expected_url = "https://sub-auth.example.com/api/v1/oauth2/authorize"
            _, query_params = assert_redirect_no_cache(response, expected_url)

            # Validate query params
            assert_authorize_query_params(
                query_params, "test_client_id", "https://{tenant_name}.app.example.com/callback", "openid email"
            )

            # Validate login state cookie is set
            assert_single_login_cookie_valid(response)

    @pytest.mark.asyncio
    async def test_login_with_tenant_name_param(self) -> None:
        """02b: Test login uses tenant name param as next priority."""
        request = create_mock_request("/login", query_params={"tenant_name": "tenantA"})
        login_config = LoginConfig(
            default_tenant_name="default-tenant",
            default_tenant_custom_domain="default.custom.com",
        )

        # Mock all the config resolver methods
        with (
            patch.object(
                self.wristband_auth._config_resolver, "get_custom_application_login_page_url", new_callable=AsyncMock
            ) as mock_custom_url,
            patch.object(
                self.wristband_auth._config_resolver, "get_is_application_custom_domain_active", new_callable=AsyncMock
            ) as mock_custom_domain,
            patch.object(
                self.wristband_auth._config_resolver, "get_parse_tenant_from_root_domain", new_callable=AsyncMock
            ) as mock_parse_tenant,
            patch.object(
                self.wristband_auth._config_resolver, "get_redirect_uri", new_callable=AsyncMock
            ) as mock_redirect_uri,
            patch("time.time", return_value=1640995200),
        ):

            mock_custom_url.return_value = None
            mock_custom_domain.return_value = False
            mock_parse_tenant.return_value = ""
            mock_redirect_uri.return_value = "https://app.example.com/callback"

            response = await self.wristband_auth.login(request, login_config)

            expected_url = "https://tenantA-auth.example.com/api/v1/oauth2/authorize"
            _, query_params = assert_redirect_no_cache(response, expected_url)

            assert_authorize_query_params(query_params, "test_client_id", "https://app.example.com/callback")

            # Validate login state cookie is set
            assert_single_login_cookie_valid(response)

    @pytest.mark.asyncio
    async def test_login_with_default_tenant_custom_domain(self) -> None:
        """03: Test login uses default tenant custom domain from LoginConfig."""
        request = create_mock_request("/login")
        login_config = LoginConfig(
            default_tenant_name="default-tenant",
            default_tenant_custom_domain="default.custom.com",
        )

        # Mock all the config resolver methods
        with (
            patch.object(
                self.wristband_auth._config_resolver, "get_custom_application_login_page_url", new_callable=AsyncMock
            ) as mock_custom_url,
            patch.object(
                self.wristband_auth._config_resolver, "get_is_application_custom_domain_active", new_callable=AsyncMock
            ) as mock_custom_domain,
            patch.object(
                self.wristband_auth._config_resolver, "get_parse_tenant_from_root_domain", new_callable=AsyncMock
            ) as mock_parse_tenant,
            patch.object(
                self.wristband_auth._config_resolver, "get_redirect_uri", new_callable=AsyncMock
            ) as mock_redirect_uri,
            patch("time.time", return_value=1640995200),
        ):

            mock_custom_url.return_value = None
            mock_custom_domain.return_value = False
            mock_parse_tenant.return_value = ""
            mock_redirect_uri.return_value = "https://app.example.com/callback"

            response = await self.wristband_auth.login(request, login_config)

            expected_url = "https://default.custom.com/api/v1/oauth2/authorize"
            _, query_params = assert_redirect_no_cache(response, expected_url)

            assert_authorize_query_params(query_params, "test_client_id", "https://app.example.com/callback")

            # Validate login state cookie is set
            assert_single_login_cookie_valid(response)

    @pytest.mark.asyncio
    async def test_login_with_default_tenant_name_only(self) -> None:
        """04: Test login uses default tenant name from LoginConfig when no other tenant values found."""
        request = create_mock_request("/login")
        login_config = LoginConfig(default_tenant_name="default-tenant")

        # Mock all the config resolver methods
        with (
            patch.object(
                self.wristband_auth._config_resolver, "get_custom_application_login_page_url", new_callable=AsyncMock
            ) as mock_custom_url,
            patch.object(
                self.wristband_auth._config_resolver, "get_is_application_custom_domain_active", new_callable=AsyncMock
            ) as mock_custom_domain,
            patch.object(
                self.wristband_auth._config_resolver, "get_parse_tenant_from_root_domain", new_callable=AsyncMock
            ) as mock_parse_tenant,
            patch.object(
                self.wristband_auth._config_resolver, "get_redirect_uri", new_callable=AsyncMock
            ) as mock_redirect_uri,
            patch("time.time", return_value=1640995200),
        ):

            mock_custom_url.return_value = None
            mock_custom_domain.return_value = False
            mock_parse_tenant.return_value = ""
            mock_redirect_uri.return_value = "https://app.example.com/callback"

            response = await self.wristband_auth.login(request, login_config)

            expected_url = "https://default-tenant-auth.example.com/api/v1/oauth2/authorize"
            _, query_params = assert_redirect_no_cache(response, expected_url)

            assert_authorize_query_params(query_params, "test_client_id", "https://app.example.com/callback")

            # Validate login state cookie is set
            assert_single_login_cookie_valid(response)


class TestWristbandAuthCreateLoginState:
    """Test cases for _create_login_state method."""

    def setup_method(self) -> None:
        """Set up test fixtures."""
        self.auth_config = AuthConfig(
            application_authorization_requests_enabled=False,
            client_id="test_client_id",
            client_secret="test_client_secret",
            login_state_secret=TEST_LOGIN_STATE_SECRET,
            login_url="https://auth.example.com/login",
            redirect_uri="https://app.example.com/callback",
            wristband_application_vanity_domain="auth.example.com",
        )
        self.wristband_auth = WristbandAuth(self.auth_config)

    def test_create_login_state_with_return_url_from_query_param(self) -> None:
        """Test _create_login_state captures return_url from request query param."""
        create_mock_request("/login", query_params={"return_url": "https://app.example.com/dashboard"})

        # Updated method signature - no request parameter needed
        result = self.wristband_auth._create_login_state(
            redirect_uri=self.auth_config.redirect_uri or "",
            return_url="https://app.example.com/dashboard",  # Pass resolved return_url directly
        )

        assert result.return_url == "https://app.example.com/dashboard"
        assert result.redirect_uri == self.auth_config.redirect_uri
        assert result.state is not None
        assert result.code_verifier is not None

    def test_create_login_state_return_url_param_takes_precedence(self) -> None:
        """Test _create_login_state uses passed return_url parameter."""
        config_return_url = "https://app.example.com/from-config"

        # Updated method signature
        result = self.wristband_auth._create_login_state(
            redirect_uri=self.auth_config.redirect_uri or "", return_url=config_return_url
        )

        assert result.return_url == config_return_url
        assert result.redirect_uri == self.auth_config.redirect_uri

    def test_create_login_state_query_param_fallback(self) -> None:
        """Test _create_login_state with None return_url parameter."""
        # Updated method signature
        result = self.wristband_auth._create_login_state(
            redirect_uri=self.auth_config.redirect_uri or "", return_url=None
        )

        # Should be None when explicitly passed as None
        assert result.return_url is None

    def test_create_login_state_no_return_url_anywhere(self) -> None:
        """Test _create_login_state handles case where no return_url is specified."""
        # Updated method signature
        result = self.wristband_auth._create_login_state(redirect_uri=self.auth_config.redirect_uri or "")

        assert result.return_url is None
        assert result.redirect_uri == self.auth_config.redirect_uri

    def test_create_login_state_with_custom_state(self) -> None:
        """Test _create_login_state includes custom state."""
        custom_state = {"app": "test", "user": "123"}

        # Updated method signature
        result = self.wristband_auth._create_login_state(
            redirect_uri=self.auth_config.redirect_uri or "", custom_state=custom_state
        )

        assert result.custom_state == custom_state

    def test_create_login_state_with_all_parameters(self) -> None:
        """Test _create_login_state with all parameters provided."""
        custom_state = {"theme": "dark"}
        config_return_url = "https://app.example.com/from-config"

        # Updated method signature
        result = self.wristband_auth._create_login_state(
            redirect_uri=self.auth_config.redirect_uri or "", custom_state=custom_state, return_url=config_return_url
        )

        assert result.custom_state == custom_state
        assert result.return_url == config_return_url
        assert result.redirect_uri == self.auth_config.redirect_uri
        assert result.state is not None
        assert result.code_verifier is not None


class TestWristbandAuthGenerateRandomString:
    """Test cases for _generate_random_string method."""

    def setup_method(self) -> None:
        """Set up test fixtures."""
        self.auth_config = AuthConfig(
            application_authorization_requests_enabled=False,
            client_id="test_client_id",
            client_secret="test_client_secret",
            login_state_secret=TEST_LOGIN_STATE_SECRET,
            login_url="https://auth.example.com/login",
            redirect_uri="https://app.example.com/callback",
            wristband_application_vanity_domain="auth.example.com",
        )
        self.wristband_auth = WristbandAuth(self.auth_config)

    def test_generate_random_string_default_length(self) -> None:
        """Test _generate_random_string with default length."""
        result = self.wristband_auth._generate_random_string()

        assert len(result) == 32
        assert isinstance(result, str)

    def test_generate_random_string_custom_length(self) -> None:
        """Test _generate_random_string with custom length."""
        result = self.wristband_auth._generate_random_string(64)

        assert len(result) == 64
        assert isinstance(result, str)

    def test_generate_random_string_different_calls_produce_different_results(self) -> None:
        """Test that multiple calls produce different results."""
        result1 = self.wristband_auth._generate_random_string()
        result2 = self.wristband_auth._generate_random_string()

        assert result1 != result2


class TestWristbandAuthEncryptDecryptLoginState:
    """Test cases for login state encryption/decryption methods."""

    def setup_method(self) -> None:
        """Set up test fixtures."""
        self.auth_config = AuthConfig(
            application_authorization_requests_enabled=False,
            client_id="test_client_id",
            client_secret="test_client_secret",
            login_state_secret=TEST_LOGIN_STATE_SECRET,
            login_url="https://auth.example.com/login",
            redirect_uri="https://app.example.com/callback",
            wristband_application_vanity_domain="auth.example.com",
        )
        self.wristband_auth = WristbandAuth(self.auth_config)

    def test_encrypt_decrypt_login_state_roundtrip(self) -> None:
        """Test encryption and decryption work together."""

        login_state = LoginState(
            state="test_state",
            code_verifier="test_verifier",
            redirect_uri="https://app.example.com/callback",
            return_url="https://app.example.com/dashboard",
            custom_state={"key": "value"},
        )

        encrypted = self.wristband_auth._encrypt_login_state(login_state)
        decrypted = self.wristband_auth._decrypt_login_state(encrypted)
        assert decrypted is not None, "Login state cookie could not be decrypted"

        assert decrypted.state == login_state.state
        assert decrypted.code_verifier == login_state.code_verifier
        assert decrypted.redirect_uri == login_state.redirect_uri
        assert decrypted.return_url == login_state.return_url
        assert decrypted.custom_state == login_state.custom_state

    def test_encrypt_login_state_exceeds_size_limit_raises_error(self) -> None:
        """Test _encrypt_login_state raises error when encrypted data exceeds 4kB."""
        large_custom_state = {"large_data": "x" * 10000}  # 10KB of data

        login_state = LoginState(
            state="test_state",
            code_verifier="test_verifier",
            redirect_uri="https://app.example.com/callback",
            return_url="https://app.example.com/dashboard",
            custom_state=large_custom_state,
        )

        with pytest.raises(TypeError, match="Login state cookie exceeds 4kB in size."):
            self.wristband_auth._encrypt_login_state(login_state)


class TestWristbandAuthGenerateCodeChallenge:
    """Test cases for _generate_code_challenge method."""

    def setup_method(self) -> None:
        """Set up test fixtures."""
        self.auth_config = AuthConfig(
            application_authorization_requests_enabled=False,
            client_id="test_client_id",
            client_secret="test_client_secret",
            login_state_secret=TEST_LOGIN_STATE_SECRET,
            login_url="https://auth.example.com/login",
            redirect_uri="https://app.example.com/callback",
            wristband_application_vanity_domain="auth.example.com",
        )
        self.wristband_auth = WristbandAuth(self.auth_config)

    def test_generate_code_challenge_produces_consistent_result(self) -> None:
        """Test _generate_code_challenge produces consistent results for same input."""
        code_verifier = "test_code_verifier_123456789"

        result1 = self.wristband_auth._generate_code_challenge(code_verifier)
        result2 = self.wristband_auth._generate_code_challenge(code_verifier)

        assert result1 == result2
        assert isinstance(result1, str)
        assert len(result1) > 0

    def test_generate_code_challenge_different_inputs_produce_different_results(self) -> None:
        """Test different code verifiers produce different challenges."""
        result1 = self.wristband_auth._generate_code_challenge("verifier1")
        result2 = self.wristband_auth._generate_code_challenge("verifier2")

        assert result1 != result2


class TestWristbandAuthAuthorizationUrl:
    """Test cases for _get_authorization_url_params and _get_tenant_level_authorization_url methods."""

    def setup_method(self) -> None:
        """Set up test fixtures."""
        self.auth_config = AuthConfig(
            application_authorization_requests_enabled=False,
            client_id="test_client_id",
            client_secret="test_client_secret",
            login_state_secret=TEST_LOGIN_STATE_SECRET,
            login_url="https://auth.example.com/login",
            redirect_uri="https://app.example.com/callback",
            wristband_application_vanity_domain="auth.example.com",
            scopes=["openid", "email", "profile"],
        )
        self.wristband_auth = WristbandAuth(self.auth_config)

    def test_tenant_level_authorization_url_with_tenant_custom_domain(self) -> None:
        """Test _get_tenant_level_authorization_url uses tenant custom domain when available."""

        request = create_mock_request("/login")
        oauth_config = OAuthAuthorizeUrlConfig(
            client_id=self.auth_config.client_id,
            redirect_uri=self.auth_config.redirect_uri or "",
            code_verifier="test_verifier",
            scopes=self.auth_config.scopes,
            state="test_state",
            tenant_custom_domain="custom.tenant.com",
            tenant_name="tenant1",
            default_tenant_custom_domain=None,
            default_tenant_name=None,
            wristband_application_vanity_domain=self.auth_config.wristband_application_vanity_domain,
        )

        params = self.wristband_auth._get_authorization_url_params(request, oauth_config)
        result = self.wristband_auth._get_tenant_level_authorization_url(params, oauth_config)

        assert result.startswith("https://custom.tenant.com/api/v1/oauth2/authorize")
        assert "client_id=test_client_id" in result
        assert "state=test_state" in result
        assert "scope=openid+email+profile" in result

    def test_tenant_level_authorization_url_with_tenant_name(self) -> None:
        """Test _get_tenant_level_authorization_url uses tenant domain name when custom domain not available."""

        request = create_mock_request("/login")
        oauth_config = OAuthAuthorizeUrlConfig(
            client_id=self.auth_config.client_id,
            redirect_uri=self.auth_config.redirect_uri or "",
            code_verifier="test_verifier",
            scopes=self.auth_config.scopes,
            state="test_state",
            tenant_custom_domain=None,
            tenant_name="tenant1",
            default_tenant_custom_domain=None,
            default_tenant_name=None,
            wristband_application_vanity_domain=self.auth_config.wristband_application_vanity_domain,
        )

        params = self.wristband_auth._get_authorization_url_params(request, oauth_config)
        result = self.wristband_auth._get_tenant_level_authorization_url(params, oauth_config)

        expected_domain = f"tenant1-{self.auth_config.wristband_application_vanity_domain}"
        assert result.startswith(f"https://{expected_domain}/api/v1/oauth2/authorize")

    def test_authorization_url_params_with_login_hint(self) -> None:
        """Test _get_authorization_url_params includes login_hint when present."""

        request = create_mock_request("/login", query_params={"login_hint": "user@example.com"})
        oauth_config = OAuthAuthorizeUrlConfig(
            client_id=self.auth_config.client_id,
            redirect_uri=self.auth_config.redirect_uri or "",
            code_verifier="test_verifier",
            scopes=self.auth_config.scopes,
            state="test_state",
            tenant_custom_domain="custom.tenant.com",
            wristband_application_vanity_domain=self.auth_config.wristband_application_vanity_domain,
        )

        result = self.wristband_auth._get_authorization_url_params(request, oauth_config)

        assert result["login_hint"] == "user@example.com"

    def test_authorization_url_params_multiple_login_hints_raises_error(self) -> None:
        """Test _get_authorization_url_params raises error when multiple login_hint params exist."""

        # Create mock with multiple login_hint values
        mock_request = create_mock_request("/login")
        mock_request.query_params.getlist = lambda key: (
            ["user1@example.com", "user2@example.com"] if key == "login_hint" else []
        )

        oauth_config = OAuthAuthorizeUrlConfig(
            client_id=self.auth_config.client_id,
            redirect_uri=self.auth_config.redirect_uri or "",
            code_verifier="test_verifier",
            scopes=self.auth_config.scopes,
            state="test_state",
            tenant_custom_domain="custom.tenant.com",
            wristband_application_vanity_domain=self.auth_config.wristband_application_vanity_domain,
        )

        with pytest.raises(TypeError, match="More than one \\[login_hint\\] query parameter was encountered"):
            self.wristband_auth._get_authorization_url_params(mock_request, oauth_config)

    def test_authorization_url_params_with_idp_hint(self) -> None:
        """Test _get_authorization_url_params includes idp_hint when present."""

        request = create_mock_request("/login", query_params={"idp_hint": "google"})
        oauth_config = OAuthAuthorizeUrlConfig(
            client_id=self.auth_config.client_id,
            redirect_uri=self.auth_config.redirect_uri or "",
            code_verifier="test_verifier",
            scopes=self.auth_config.scopes,
            state="test_state",
            tenant_custom_domain="custom.tenant.com",
            wristband_application_vanity_domain=self.auth_config.wristband_application_vanity_domain,
        )

        result = self.wristband_auth._get_authorization_url_params(request, oauth_config)

        assert result["idp_hint"] == "google"

    def test_authorization_url_params_multiple_idp_hints_raises_error(self) -> None:
        """Test _get_authorization_url_params raises error when multiple idp_hint params exist."""

        # Create mock with multiple idp_hint values
        mock_request = create_mock_request("/login")
        mock_request.query_params.getlist = lambda key: (["google", "facebook"] if key == "idp_hint" else [])

        oauth_config = OAuthAuthorizeUrlConfig(
            client_id=self.auth_config.client_id,
            redirect_uri=self.auth_config.redirect_uri or "",
            code_verifier="test_verifier",
            scopes=self.auth_config.scopes,
            state="test_state",
            tenant_custom_domain="custom.tenant.com",
            wristband_application_vanity_domain=self.auth_config.wristband_application_vanity_domain,
        )

        with pytest.raises(TypeError, match="More than one \\[idp_hint\\] query parameter was encountered"):
            self.wristband_auth._get_authorization_url_params(mock_request, oauth_config)


class TestWristbandAuthAppLevelUrls:
    """Test cases for _get_app_level_authorization_url and _get_app_level_login_url methods."""

    def setup_method(self) -> None:
        """Set up test fixtures."""
        self.auth_config = AuthConfig(
            application_authorization_requests_enabled=False,
            client_id="test_client_id",
            client_secret="test_client_secret",
            login_state_secret=TEST_LOGIN_STATE_SECRET,
            login_url="https://auth.example.com/login",
            redirect_uri="https://app.example.com/callback",
            wristband_application_vanity_domain="auth.example.com",
        )
        self.wristband_auth = WristbandAuth(self.auth_config)

    def test_app_level_authorization_url_uses_bare_vanity_domain(self) -> None:
        """Test the app-level authorize URL has no tenant prefix on the vanity domain."""
        params = {"client_id": "test_client_id", "state": "test_state"}

        result = self.wristband_auth._get_app_level_authorization_url("auth.example.com", params)

        assert result == "https://auth.example.com/api/v1/oauth2/authorize?client_id=test_client_id&state=test_state"

    def test_app_level_authorization_url_encodes_params(self) -> None:
        """Test the app-level authorize URL URL-encodes its query params."""
        params = {
            "redirect_uri": "https://app.example.com/callback",
            "scope": "openid offline_access",
            "login_hint": "user@example.com",
        }

        result = self.wristband_auth._get_app_level_authorization_url("auth.example.com", params)

        parsed = urlparse(result)
        assert parsed.netloc == "auth.example.com"
        assert parsed.path == "/api/v1/oauth2/authorize"
        assert parse_qs(parsed.query) == {
            "redirect_uri": ["https://app.example.com/callback"],
            "scope": ["openid offline_access"],
            "login_hint": ["user@example.com"],
        }
        assert "redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback" in result

    def test_app_level_authorization_url_matches_tenant_level_params(self) -> None:
        """Test the app-level and tenant-level URLs carry identical params, differing only in host."""
        request = create_mock_request("/login", query_params={"login_hint": "user@example.com"})
        oauth_config = OAuthAuthorizeUrlConfig(
            client_id="test_client_id",
            redirect_uri="https://app.example.com/callback",
            code_verifier="test_verifier",
            scopes=["openid", "email"],
            state="test_state",
            tenant_name="tenant1",
            wristband_application_vanity_domain="auth.example.com",
        )
        params = self.wristband_auth._get_authorization_url_params(request, oauth_config)

        app_url = urlparse(self.wristband_auth._get_app_level_authorization_url("auth.example.com", params))
        tenant_url = urlparse(self.wristband_auth._get_tenant_level_authorization_url(params, oauth_config))

        assert app_url.netloc == "auth.example.com"
        assert tenant_url.netloc == "tenant1-auth.example.com"
        assert app_url.path == tenant_url.path
        assert app_url.query == tenant_url.query

    def test_app_level_login_url_defaults_to_wristband_hosted_page(self) -> None:
        """Test the app-level login URL uses the Wristband-hosted login page by default."""
        result = self.wristband_auth._get_app_level_login_url("auth.example.com", "test_client_id")

        assert result == "https://auth.example.com/login?client_id=test_client_id"

    def test_app_level_login_url_uses_custom_page(self) -> None:
        """Test the app-level login URL uses the custom application login page when provided."""
        result = self.wristband_auth._get_app_level_login_url(
            "auth.example.com", "test_client_id", "https://custom.example.com/discover"
        )

        assert result == "https://custom.example.com/discover?client_id=test_client_id"

    def test_app_level_login_url_empty_custom_page_falls_back(self) -> None:
        """Test an empty custom application login page URL falls back to the Wristband-hosted page."""
        result = self.wristband_auth._get_app_level_login_url("auth.example.com", "test_client_id", "")

        assert result == "https://auth.example.com/login?client_id=test_client_id"

    def test_app_level_login_url_includes_encoded_return_url_as_state(self) -> None:
        """Test the return URL is URL-encoded into the state param."""
        result = self.wristband_auth._get_app_level_login_url(
            "auth.example.com", "test_client_id", None, "https://app.example.com/dashboard?tab=1"
        )

        assert result == (
            "https://auth.example.com/login?client_id=test_client_id"
            "&state=https%3A%2F%2Fapp.example.com%2Fdashboard%3Ftab%3D1"
        )

    def test_app_level_login_url_omits_state_without_return_url(self) -> None:
        """Test no state param is added when there is no return URL."""
        result = self.wristband_auth._get_app_level_login_url("auth.example.com", "test_client_id", None, None)

        assert "state=" not in result


class TestWristbandAuthCookieManagement:
    """Test cases for login state cookie management methods."""

    def setup_method(self) -> None:
        """Set up test fixtures."""
        self.auth_config = AuthConfig(
            application_authorization_requests_enabled=False,
            client_id="test_client_id",
            client_secret="test_client_secret",
            login_state_secret=TEST_LOGIN_STATE_SECRET,
            login_url="https://auth.example.com/login",
            redirect_uri="https://app.example.com/callback",
            wristband_application_vanity_domain="auth.example.com",
        )
        self.wristband_auth = WristbandAuth(self.auth_config)

    def test_get_login_state_cookie_finds_matching_cookie(self) -> None:
        """Test _get_login_state_cookie finds cookie matching state parameter."""
        request = create_mock_request(
            "/callback",
            query_params={"state": "test_state_123"},
            cookies={
                "login#test_state_123#1640995200000": "encrypted_data_1",
                "login#other_state#1640995201000": "encrypted_data_2",
                "unrelated_cookie": "unrelated_value",
            },
        )

        cookie_name, cookie_value = self.wristband_auth._get_login_state_cookie(request)

        assert cookie_name == "login#test_state_123#1640995200000"
        assert cookie_value == "encrypted_data_1"

    def test_get_login_state_cookie_no_matching_cookie(self) -> None:
        """Test _get_login_state_cookie returns None when no matching cookie found."""
        request = create_mock_request(
            "/callback",
            query_params={"state": "missing_state"},
            cookies={
                "login#other_state#1640995200000": "encrypted_data",
                "unrelated_cookie": "unrelated_value",
            },
        )

        cookie_name, cookie_value = self.wristband_auth._get_login_state_cookie(request)

        assert cookie_name is None
        assert cookie_value is None

    def test_get_login_state_cookie_no_state_parameter(self) -> None:
        """Test _get_login_state_cookie handles missing state parameter."""
        request = create_mock_request("/callback", cookies={"login#some_state#1640995200000": "encrypted_data"})

        cookie_name, cookie_value = self.wristband_auth._get_login_state_cookie(request)

        assert cookie_name is None
        assert cookie_value is None

    def test_clear_oldest_login_state_cookie_no_cleanup_when_less_than_three(self) -> None:
        """Test _clear_oldest_login_state_cookie does nothing when fewer than 3 cookies exist."""
        from fastapi.responses import RedirectResponse

        # Create a request with only 2 login cookies
        request = create_mock_request(
            "/login",
            cookies={
                "login#state1#1640995200000": "data1",
                "login#state2#1640995300000": "data2",
                "other_cookie": "unrelated",
            },
        )

        response = RedirectResponse(url="https://example.com")

        # Call the method
        self.wristband_auth._clear_oldest_login_state_cookie(request, response, False)

        # Check that no cookies were deleted
        set_cookie_headers = [h for h in response.raw_headers if h[0] == b"set-cookie"]
        assert len(set_cookie_headers) == 0

    def test_clear_oldest_login_state_cookie_removes_oldest_when_three_or_more_exist(self) -> None:
        """Test _clear_oldest_login_state_cookie removes oldest cookies when 3+ exist."""
        from fastapi.responses import RedirectResponse

        # Create a request with 4 login cookies (should trigger cleanup of 2 oldest)
        request = create_mock_request(
            "/login",
            cookies={
                "login#state1#1640995100000": "data1",  # oldest
                "login#state2#1640995200000": "data2",  # second oldest
                "login#state3#1640995300000": "data3",  # second newest
                "login#state4#1640995400000": "data4",  # newest
                "other_cookie": "unrelated",  # non-login cookie
            },
        )

        response = RedirectResponse(url="https://example.com")

        # Call the method
        self.wristband_auth._clear_oldest_login_state_cookie(request, response, False)

        # Check that delete_cookie was called for the 2 oldest cookies
        # We need to inspect the response headers to see what cookies were deleted
        set_cookie_headers = [h for h in response.raw_headers if h[0] == b"set-cookie"]

        # Should have 2 delete cookie operations (for the 2 oldest)
        assert len(set_cookie_headers) == 2

        # Verify the oldest cookies are being deleted (Max-Age=0 indicates deletion)
        cookie_headers_str = [header[1].decode() for header in set_cookie_headers]

        # Both oldest cookies should be in the deletion headers
        oldest_cookie_deleted = any("login#state1#1640995100000" in header for header in cookie_headers_str)
        second_oldest_deleted = any("login#state2#1640995200000" in header for header in cookie_headers_str)

        assert oldest_cookie_deleted
        assert second_oldest_deleted

    def _set_cookie_headers(self, response: Response) -> list[str]:
        """Return the decoded set-cookie headers of a response."""
        return [value.decode() for key, value in response.raw_headers if key == b"set-cookie"]

    def _request_with_three_login_cookies(self) -> Request:
        """Create a request with 3 login state cookies, so the oldest one gets pruned."""
        return create_mock_request(
            "/login",
            cookies={
                "login#state1#1640995100000": "data1",
                "login#state2#1640995200000": "data2",
                "login#state3#1640995300000": "data3",
            },
        )

    def test_create_login_state_cookie_with_domain(self) -> None:
        """Test _create_login_state_cookie sets the Domain attribute when a domain is provided."""
        response = Response()

        self.wristband_auth._create_login_state_cookie(response, "test_state", "encrypted", False, ".example.com")

        headers = self._set_cookie_headers(response)
        assert len(headers) == 1
        assert "Domain=.example.com" in headers[0]
        assert "Max-Age=3600" in headers[0]

    def test_create_login_state_cookie_without_domain(self) -> None:
        """Test _create_login_state_cookie sets a host-only cookie when no domain is provided."""
        response = Response()

        self.wristband_auth._create_login_state_cookie(response, "test_state", "encrypted", False)

        headers = self._set_cookie_headers(response)
        assert len(headers) == 1
        assert "Domain=" not in headers[0]

    def test_clear_login_state_cookie_with_domain(self) -> None:
        """Test _clear_login_state_cookie sets the Domain attribute when a domain is provided."""
        response = Response()

        self.wristband_auth._clear_login_state_cookie(response, "login#test_state#1640995200000", False, ".example.com")

        headers = self._set_cookie_headers(response)
        assert len(headers) == 1
        assert headers[0].startswith("login#test_state#1640995200000=")
        assert "Domain=.example.com" in headers[0]
        assert "Max-Age=0" in headers[0]

    def test_clear_login_state_cookie_without_domain(self) -> None:
        """Test _clear_login_state_cookie clears a host-only cookie when no domain is provided."""
        response = Response()

        self.wristband_auth._clear_login_state_cookie(response, "login#test_state#1640995200000", False)

        headers = self._set_cookie_headers(response)
        assert len(headers) == 1
        assert "Domain=" not in headers[0]
        assert "Max-Age=0" in headers[0]

    def test_clear_oldest_login_state_cookie_with_domain(self) -> None:
        """Test _clear_oldest_login_state_cookie deletes the oldest cookie with the Domain attribute."""
        response = Response()

        self.wristband_auth._clear_oldest_login_state_cookie(
            self._request_with_three_login_cookies(), response, False, ".example.com"
        )

        headers = self._set_cookie_headers(response)
        assert len(headers) == 1
        assert headers[0].startswith("login#state1#1640995100000=")
        assert "Domain=.example.com" in headers[0]
        assert "Max-Age=0" in headers[0]

    def test_clear_oldest_login_state_cookie_without_domain(self) -> None:
        """Test _clear_oldest_login_state_cookie deletes the oldest cookie as host-only when no domain is provided."""
        response = Response()

        self.wristband_auth._clear_oldest_login_state_cookie(self._request_with_three_login_cookies(), response, False)

        headers = self._set_cookie_headers(response)
        assert len(headers) == 1
        assert headers[0].startswith("login#state1#1640995100000=")
        assert "Domain=" not in headers[0]

    @pytest.mark.parametrize(
        "enabled, root_domain, expected",
        [
            (True, "example.com", ".example.com"),
            (False, "example.com", None),
            (True, "", None),
            (False, "", None),
        ],
    )
    def test_resolve_login_state_cookie_domain(self, enabled: bool, root_domain: str, expected: Optional[str]) -> None:
        """Test the cookie domain is the root domain only when the flag is on and tenant subdomains are used."""
        assert self.wristband_auth._resolve_login_state_cookie_domain(enabled, root_domain) == expected


class TestWristbandAuthBuildTenantLoginUrl:
    """Test cases for tenant login URL building functionality."""

    def setup_method(self) -> None:
        """Set up test fixtures."""
        self.auth_config = AuthConfig(
            application_authorization_requests_enabled=False,
            client_id="test_client_id",
            client_secret="test_client_secret",
            login_state_secret=TEST_LOGIN_STATE_SECRET,
            login_url="https://auth.example.com/login",
            redirect_uri="https://app.example.com/callback",
            wristband_application_vanity_domain="auth.example.com",
        )
        self.wristband_auth = WristbandAuth(self.auth_config)

    def test_build_tenant_login_url_with_subdomain_parsing(self) -> None:
        """Test tenant login URL building with subdomain parsing enabled."""
        config_with_subdomain = AuthConfig(
            application_authorization_requests_enabled=False,
            client_id="test_client_id",
            client_secret="test_client_secret",
            login_state_secret=TEST_LOGIN_STATE_SECRET,
            login_url="https://{tenant_name}.auth.example.com/login",
            redirect_uri="https://{tenant_name}.app.example.com/callback",
            wristband_application_vanity_domain="auth.example.com",
        )
        wristband_auth = WristbandAuth(config_with_subdomain)

        # Test the behavior when building tenant login URL
        # When subdomain parsing is enabled, tenant is extracted from host subdomain
        request = create_mock_request(
            "/callback", query_params={"state": "test_state"}, host="tenant1.auth.example.com"
        )

        # The tenant login URL building logic is embedded in callback method
        # We can test this indirectly by checking how tenant name resolution works
        tenant_name = wristband_auth._resolve_tenant_name(request, "auth.example.com", False)
        assert tenant_name == "tenant1"

    def test_build_tenant_login_url_without_subdomain_parsing(self) -> None:
        """Test tenant login URL building without subdomain parsing."""
        request = create_mock_request("/callback", query_params={"state": "test_state", "tenant_name": "tenant1"})

        tenant_name = self.wristband_auth._resolve_tenant_name(request, None, False)
        assert tenant_name == "tenant1"

    def test_build_tenant_login_url_with_tenant_custom_domain(self) -> None:
        """Test tenant login URL building with custom domain parameter."""
        request = create_mock_request(
            "/callback",
            query_params={
                "state": "test_state",
                "tenant_name": "tenant1",
                "tenant_custom_domain": "custom.tenant.com",
            },
        )

        tenant_custom_domain = self.wristband_auth._resolve_tenant_custom_domain_param(request)
        assert tenant_custom_domain == "custom.tenant.com"


class TestWristbandAuthResolveTenantMethods:
    """Test cases for tenant resolution helper methods."""

    def setup_method(self) -> None:
        """Set up test fixtures."""
        self.auth_config = AuthConfig(
            application_authorization_requests_enabled=False,
            client_id="test_client_id",
            client_secret="test_client_secret",
            login_state_secret=TEST_LOGIN_STATE_SECRET,
            login_url="https://auth.example.com/login",
            redirect_uri="https://app.example.com/callback",
            wristband_application_vanity_domain="auth.example.com",
        )
        self.wristband_auth = WristbandAuth(self.auth_config)

    def test_resolve_tenant_name_from_subdomain(self) -> None:
        """Test _resolve_tenant_name extracts tenant from subdomain."""
        config_with_subdomain = AuthConfig(
            application_authorization_requests_enabled=False,
            client_id="test_client_id",
            client_secret="test_client_secret",
            login_state_secret=TEST_LOGIN_STATE_SECRET,
            login_url="https://{tenant_name}.auth.example.com/login",
            redirect_uri="https://{tenant_name}.app.example.com/callback",
            wristband_application_vanity_domain="auth.example.com",
        )
        wristband_auth = WristbandAuth(config_with_subdomain)

        request = create_mock_request("/login", host="tenant1.auth.example.com")
        result = wristband_auth._resolve_tenant_name(request, "auth.example.com", False)

        assert result == "tenant1"

    def test_resolve_tenant_name_from_query_param(self) -> None:
        """Test _resolve_tenant_name gets tenant from query parameter."""
        request = create_mock_request("/login", query_params={"tenant_name": "tenant1"})

        result = self.wristband_auth._resolve_tenant_name(request, None, False)

        assert result == "tenant1"

    def test_resolve_tenant_custom_domain_param_success(self) -> None:
        """Test _resolve_tenant_custom_domain_param extracts custom domain."""
        request = create_mock_request("/login", query_params={"tenant_custom_domain": "custom.tenant.com"})

        result = self.wristband_auth._resolve_tenant_custom_domain_param(request)

        assert result == "custom.tenant.com"

    def test_resolve_tenant_custom_domain_param_missing(self) -> None:
        """Test _resolve_tenant_custom_domain_param returns empty string when parameter missing."""
        request = create_mock_request("/login")

        result = self.wristband_auth._resolve_tenant_custom_domain_param(request)

        assert result == ""

    def test_resolve_tenant_custom_domain_param_multiple_values_raises_error(self) -> None:
        """Test _resolve_tenant_custom_domain_param raises error for multiple values."""
        mock_request = create_mock_request("/login")
        mock_request.query_params.getlist = lambda key: (
            ["domain1.com", "domain2.com"] if key == "tenant_custom_domain" else []
        )

        with pytest.raises(TypeError, match="More than one \\[tenant_custom_domain\\] query parameter was encountered"):
            self.wristband_auth._resolve_tenant_custom_domain_param(mock_request)

    def test_resolve_tenant_name_multiple_values_raises_error(self) -> None:
        """Test _resolve_tenant_name raises error for multiple values."""
        mock_request = create_mock_request("/login")
        mock_request.query_params.getlist = lambda key: ["tenant1", "tenant2"] if key == "tenant_name" else []

        with pytest.raises(TypeError, match="More than one \\[tenant_name\\] query parameter was encountered"):
            self.wristband_auth._resolve_tenant_name(mock_request, None, False)

    def test_resolve_tenant_name_from_subdomain_with_port(self) -> None:
        """Test _resolve_tenant_name extracts tenant from subdomain and strips port."""
        config_with_subdomain = AuthConfig(
            application_authorization_requests_enabled=False,
            client_id="test_client_id",
            client_secret="test_client_secret",
            login_state_secret=TEST_LOGIN_STATE_SECRET,
            login_url="https://{tenant_name}.auth.example.com/login",
            redirect_uri="https://{tenant_name}.app.example.com/callback",
            wristband_application_vanity_domain="auth.example.com",
        )
        wristband_auth = WristbandAuth(config_with_subdomain)

        request = create_mock_request("/login", host="tenant1.auth.example.com:8080")
        result = wristband_auth._resolve_tenant_name(request, "auth.example.com", False)

        assert result == "tenant1"

    def test_resolve_tenant_name_from_subdomain_with_https_port(self) -> None:
        """Test _resolve_tenant_name extracts tenant from subdomain and strips HTTPS port."""
        config_with_subdomain = AuthConfig(
            application_authorization_requests_enabled=False,
            client_id="test_client_id",
            client_secret="test_client_secret",
            login_state_secret=TEST_LOGIN_STATE_SECRET,
            login_url="https://{tenant_name}.auth.example.com/login",
            redirect_uri="https://{tenant_name}.app.example.com/callback",
            wristband_application_vanity_domain="auth.example.com",
        )
        wristband_auth = WristbandAuth(config_with_subdomain)

        request = create_mock_request("/login", host="tenant1.auth.example.com:443")
        result = wristband_auth._resolve_tenant_name(request, "auth.example.com", False)

        assert result == "tenant1"

    def test_resolve_tenant_name_from_subdomain_mismatched_root_domain(self) -> None:
        """Test _resolve_tenant_name returns empty string when root domain doesn't match."""
        config_with_subdomain = AuthConfig(
            application_authorization_requests_enabled=False,
            client_id="test_client_id",
            client_secret="test_client_secret",
            login_state_secret=TEST_LOGIN_STATE_SECRET,
            login_url="https://{tenant_name}.auth.example.com/login",
            redirect_uri="https://{tenant_name}.app.example.com/callback",
            wristband_application_vanity_domain="auth.example.com",
        )
        wristband_auth = WristbandAuth(config_with_subdomain)

        request = create_mock_request("/login", host="tenant1.wrong.com")
        result = wristband_auth._resolve_tenant_name(request, "auth.example.com", False)

        assert result == ""

    def test_resolve_tenant_name_from_subdomain_no_subdomain(self) -> None:
        """Test _resolve_tenant_name returns empty string when no subdomain present."""
        config_with_subdomain = AuthConfig(
            application_authorization_requests_enabled=False,
            client_id="test_client_id",
            client_secret="test_client_secret",
            login_state_secret=TEST_LOGIN_STATE_SECRET,
            login_url="https://{tenant_name}.auth.example.com/login",
            redirect_uri="https://{tenant_name}.app.example.com/callback",
            wristband_application_vanity_domain="auth.example.com",
        )
        wristband_auth = WristbandAuth(config_with_subdomain)

        request = create_mock_request("/login", host="auth.example.com")
        result = wristband_auth._resolve_tenant_name(request, "auth.example.com", False)

        assert result == ""

    def test_resolve_tenant_name_from_subdomain_no_dots(self) -> None:
        """Test _resolve_tenant_name returns empty string when hostname has no dots."""
        config_with_subdomain = AuthConfig(
            application_authorization_requests_enabled=False,
            client_id="test_client_id",
            client_secret="test_client_secret",
            login_state_secret=TEST_LOGIN_STATE_SECRET,
            login_url="https://{tenant_name}.auth.example.com/login",
            redirect_uri="https://{tenant_name}.app.example.com/callback",
            wristband_application_vanity_domain="auth.example.com",
        )
        wristband_auth = WristbandAuth(config_with_subdomain)

        request = create_mock_request("/login", host="localhost")
        result = wristband_auth._resolve_tenant_name(request, "auth.example.com", False)

        assert result == ""

    def test_resolve_tenant_name_from_subdomain_with_port_and_no_dots(self) -> None:
        """Test _resolve_tenant_name returns empty string when hostname with port has no dots."""
        config_with_subdomain = AuthConfig(
            application_authorization_requests_enabled=False,
            client_id="test_client_id",
            client_secret="test_client_secret",
            login_state_secret=TEST_LOGIN_STATE_SECRET,
            login_url="https://{tenant_name}.auth.example.com/login",
            redirect_uri="https://{tenant_name}.app.example.com/callback",
            wristband_application_vanity_domain="auth.example.com",
        )
        wristband_auth = WristbandAuth(config_with_subdomain)

        request = create_mock_request("/login", host="localhost:8080")
        result = wristband_auth._resolve_tenant_name(request, "auth.example.com", False)

        assert result == ""


class TestWristbandAuthAssertSingleParam:
    """Test cases for _assert_single_param helper method."""

    def setup_method(self) -> None:
        """Set up test fixtures."""
        self.auth_config = AuthConfig(
            application_authorization_requests_enabled=False,
            client_id="test_client_id",
            client_secret="test_client_secret",
            login_state_secret=TEST_LOGIN_STATE_SECRET,
            login_url="https://auth.example.com/login",
            redirect_uri="https://app.example.com/callback",
            wristband_application_vanity_domain="auth.example.com",
        )
        self.wristband_auth = WristbandAuth(self.auth_config)

    def test_assert_single_param_single_value(self) -> None:
        """Test _assert_single_param returns single parameter value."""
        request = create_mock_request("/test", query_params={"param": "value"})

        result = self.wristband_auth._assert_single_param(request, "param")

        assert result == "value"

    def test_assert_single_param_missing_value(self) -> None:
        """Test _assert_single_param returns None for missing parameter."""
        request = create_mock_request("/test")

        result = self.wristband_auth._assert_single_param(request, "param")

        assert result is None

    def test_assert_single_param_multiple_values_raises_error(self) -> None:
        """Test _assert_single_param raises error for duplicate parameters."""
        # Create mock with multiple values
        mock_request = create_mock_request("/test")
        mock_request.query_params.getlist = lambda key: ["value1", "value2"] if key == "param" else []

        with pytest.raises(
            TypeError, match="Duplicate query parameter \\[param\\] passed from Wristband during callback"
        ):
            self.wristband_auth._assert_single_param(mock_request, "param")

    def test_assert_single_param_empty_value(self) -> None:
        """Test _assert_single_param handles empty parameter value."""
        request = create_mock_request("/test", query_params={"param": ""})

        result = self.wristband_auth._assert_single_param(request, "param")

        assert result == ""


class TestWristbandAuthResolveReturnUrl:
    """Test cases for _resolve_return_url method."""

    def setup_method(self) -> None:
        """Set up test fixtures."""
        self.auth_config = AuthConfig(
            application_authorization_requests_enabled=False,
            client_id="test_client_id",
            client_secret="test_client_secret",
            login_state_secret=TEST_LOGIN_STATE_SECRET,
            login_url="https://auth.example.com/login",
            redirect_uri="https://app.example.com/callback",
            wristband_application_vanity_domain="auth.example.com",
        )
        self.wristband_auth = WristbandAuth(self.auth_config)

    def test_resolve_return_url_from_query_param(self) -> None:
        """Test _resolve_return_url extracts return_url from request query param."""
        request = create_mock_request("/login", query_params={"return_url": "https://app.example.com/dashboard"})

        result = self.wristband_auth._resolve_return_url(request)

        assert result == "https://app.example.com/dashboard"

    def test_resolve_return_url_parameter_takes_precedence(self) -> None:
        """Test _resolve_return_url uses passed return_url parameter over query param."""
        request = create_mock_request("/login", query_params={"return_url": "https://app.example.com/from-query"})
        config_return_url = "https://app.example.com/from-config"

        result = self.wristband_auth._resolve_return_url(request, config_return_url)

        # The passed parameter should take precedence
        assert result == config_return_url

    def test_resolve_return_url_query_param_fallback(self) -> None:
        """Test _resolve_return_url falls back to query param when no return_url parameter passed."""
        request = create_mock_request("/login", query_params={"return_url": "https://app.example.com/from-query"})

        result = self.wristband_auth._resolve_return_url(request, None)

        # Should fall back to query param
        assert result == "https://app.example.com/from-query"

    def test_resolve_return_url_empty_string_falls_back_to_query(self) -> None:
        """Test _resolve_return_url treats empty string as falsy and falls back to query param."""
        request = create_mock_request("/login", query_params={"return_url": "https://app.example.com/from-query"})

        result = self.wristband_auth._resolve_return_url(request, "")

        # Empty string should be falsy, so should fall back to query param
        assert result == "https://app.example.com/from-query"

    def test_resolve_return_url_multiple_return_urls_raises_error(self) -> None:
        """Test _resolve_return_url raises error when multiple return_url params exist."""
        # Create mock with multiple return_url values
        mock_request = create_mock_request("/login")
        mock_request.query_params.getlist = lambda key: ["url1", "url2"] if key == "return_url" else []

        with pytest.raises(TypeError, match="More than one \\[return_url\\] query parameter was encountered"):
            self.wristband_auth._resolve_return_url(mock_request)

    def test_resolve_return_url_no_return_url_anywhere(self) -> None:
        """Test _resolve_return_url handles case where no return_url is specified anywhere."""
        request = create_mock_request("/login")

        result = self.wristband_auth._resolve_return_url(request)

        assert result is None

    def test_resolve_return_url_long_query_param_kept(self) -> None:
        """Test _resolve_return_url keeps a long return URL, since the login state cookie holds it at any length."""
        long_url = "https://app.example.com/" + "x" * 1000
        request = create_mock_request("/login", query_params={"return_url": long_url})

        assert self.wristband_auth._resolve_return_url(request) == long_url

    def test_resolve_return_url_long_login_config_value_kept(self) -> None:
        """Test _resolve_return_url keeps a long LoginConfig return URL."""
        long_url = "https://app.example.com/" + "x" * 1000
        request = create_mock_request("/login")

        assert self.wristband_auth._resolve_return_url(request, long_url) == long_url

    def test_app_level_login_url_keeps_state_at_max_length(self) -> None:
        """Test the return URL goes in the state param when it's exactly 512 characters."""
        base_url = "https://app.example.com/"
        exact_length_url = base_url + "x" * (512 - len(base_url))

        result = self.wristband_auth._get_app_level_login_url(
            "auth.example.com", "test_client_id", None, exact_length_url
        )

        assert "&state=" in result

    def test_app_level_login_url_drops_state_over_max_length(self) -> None:
        """Test the return URL is dropped from the state param when it's over 512 characters."""
        base_url = "https://app.example.com/"
        long_url = base_url + "x" * (513 - len(base_url))

        with patch("logging.Logger.debug") as mock_debug:
            result = self.wristband_auth._get_app_level_login_url("auth.example.com", "test_client_id", None, long_url)

        assert result == "https://auth.example.com/login?client_id=test_client_id"
        mock_debug.assert_called_once()
        assert "Return URL exceeds 512 characters" in mock_debug.call_args[0][0]

    def test_app_level_login_url_checks_raw_length_before_encoding(self) -> None:
        """Test the 512-character limit applies to the raw value, not the longer URL-encoded value."""
        # 512 raw characters, but URL encoding expands each "/" to "%2F".
        url = "https://app.example.com/" + "/" * (512 - len("https://app.example.com/"))

        result = self.wristband_auth._get_app_level_login_url("auth.example.com", "test_client_id", None, url)

        assert "&state=" in result
