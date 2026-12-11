import base64
import hashlib
import inspect
import logging
import re
import secrets
import time
from datetime import datetime
from typing import Any, Awaitable, Callable, List, Literal, Optional, Tuple, Union, cast
from urllib.parse import quote, urlencode, urljoin, urlsplit, urlunsplit

import httpx2
from cryptography.fernet import InvalidToken
from fastapi import HTTPException, Request, Response, status
from fastapi.responses import RedirectResponse
from wristband.python_jwt import (
    JWTPayload,
    JwtValidationResult,
    WristbandJwtValidator,
    WristbandJwtValidatorConfig,
    create_wristband_jwt_validator,
)

from .client import WristbandApiClient
from .config_resolver import ConfigResolver
from .csrf import is_csrf_token_valid
from .exceptions import InvalidGrantError, WristbandError
from .models import (
    AuthConfig,
    AuthResult,
    AuthStrategy,
    CallbackData,
    CallbackFailureReason,
    CallbackResult,
    CallbackResultType,
    CompletedCallbackResult,
    JWTAuthConfig,
    JWTAuthResult,
    LoginConfig,
    LoginState,
    LogoutConfig,
    OAuthAuthorizeUrlConfig,
    RedirectRequiredCallbackResult,
    Session,
    SessionAuthConfig,
    TokenData,
    UserInfo,
    WristbandTokenResponse,
)
from .utils import DataEncryptor, to_safe_domain_name, to_safe_tenant_name

_logger: logging.Logger = logging.getLogger(__name__)


class WristbandAuth:
    """
    WristbandAuth provides methods for seamless interaction with Wristband for authenticating application users.
    It can handle the following:
    - Initiate a login request by redirecting to Wristband.
    - Receive callback requests from Wristband to complete a login request.
    - Retrive all necessary JWT tokens and userinfo to start an application session.
    - Logout a user from the application by revoking refresh tokens and redirecting to Wristband.
    - Checking for expired access tokens and refreshing them automatically, if necessary.
    """

    _cookie_prefix: str = "login#"
    _login_state_cookie_separator: str = "#"
    _login_state_cookie_max_age = 3600  # 1 hour
    _state_param_char_max_len = 512
    _tenant_placeholder_pattern = re.compile(r"\{tenant_name\}")
    # Per the WHATWG URL Standard, browsers strip these from both ends of a URL and drop tabs and newlines anywhere.
    _url_c0_control_or_space = "".join(chr(code) for code in range(0x21))
    _url_tab_or_newline_pattern = re.compile(r"[\t\n\r]")
    _url_scheme_pattern = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.\-]*):")

    def __init__(self, auth_config: AuthConfig) -> None:
        self._config_resolver = ConfigResolver(auth_config)
        self._jwt_validator: Optional[WristbandJwtValidator] = None
        self._wristband_api = WristbandApiClient(
            wristband_application_vanity_domain=self._config_resolver.get_wristband_application_vanity_domain(),
            client_id=self._config_resolver.get_client_id(),
            client_secret=self._config_resolver.get_client_secret(),
        )
        self._login_state_encryptor = DataEncryptor(secret_key=self._config_resolver.get_login_state_secret())

    #################################
    #  DISCOVER
    #################################

    async def discover(self) -> None:
        """
        Immediately fetch and resolve all auto-configuration values from the Wristband SDK Configuration Endpoint.
        This is useful when you want to fail fast if auto-configuration is unavailable, or when you need configuration
        values resolved before making any auth method calls. Manual configuration values take precedence over
        auto-configured values.
        """
        if not self._config_resolver.get_auto_configure_enabled():
            raise WristbandError(
                "Cannot preload configs when auto_configure_enabled is false. " "Use create_wristband_auth() instead."
            )

        await self._config_resolver.preload_sdk_config()

    #################################
    #  LOGIN
    #################################

    async def login(self, request: Request, config: LoginConfig = LoginConfig()) -> Response:
        """
        Initiates a login request by redirecting to Wristband. Constructs an OAuth2 Authorization
        Request to begin the Authorization Code flow.

        The incoming FastAPI request can include Wristband-specific query parameters:
        - idp_hint: A hint to Wristband about which identity provider the user should be redirected to. When present,
          Wristband will bypass the Tenant Login Page and send the user directly to the specified identity provider.
        - login_hint: A hint about the user's preferred login identifier. This is passed as a query
          parameter in the redirect to the Authorize URL.
        - return_url: The URL to redirect the user to after authentication.
        - tenant_custom_domain: The tenant-specific custom domain, if applicable. Used as the domain
          for the Authorize URL when present.
        - tenant_name: The tenant's name. Used as a subdomain or vanity domain in the
          Authorize URL if not using tenant custom domains.

        Args:
            request (Request): The FastAPI request object.
            config (LoginConfig, optional): Additional configuration for the login request.

        Returns:
            Response: A FastAPI Response object that redirects the user to the Wristband
            Authorize endpoint.
        """

        # Fetch our SDK configs
        application_authorization_requests_enabled = (
            await self._config_resolver.get_application_authorization_requests_enabled()
        )
        client_id = self._config_resolver.get_client_id()
        custom_application_login_page_url = await self._config_resolver.get_custom_application_login_page_url()
        dangerously_disable_secure_cookies = self._config_resolver.get_dangerously_disable_secure_cookies()
        is_application_custom_domain_active = await self._config_resolver.get_is_application_custom_domain_active()
        parse_tenant_from_root_domain = await self._config_resolver.get_parse_tenant_from_root_domain()
        redirect_uri = await self._config_resolver.get_redirect_uri()
        scopes = self._config_resolver.get_scopes()
        trust_proxy_headers = self._config_resolver.get_trust_proxy_headers()
        wristband_application_vanity_domain = self._config_resolver.get_wristband_application_vanity_domain()

        # Determine which domain-related values are present as it will be needed for the authorize URL.
        tenant_custom_domain: str = await self._resolve_valid_tenant_custom_domain(
            self._resolve_tenant_custom_domain_param(request)
        )
        tenant_name: str = self._resolve_tenant_name(request, parse_tenant_from_root_domain, trust_proxy_headers)
        default_tenant_custom_domain: str = to_safe_domain_name(config.default_tenant_custom_domain)
        default_tenant_name: str = to_safe_tenant_name(config.default_tenant_name)

        resovled_return_url: Optional[str] = self._resolve_return_url(request, config.return_url)

        # Create the login state which will be cached in a cookie so that it can be accessed in the callback.
        login_state: LoginState = self._create_login_state(redirect_uri, config.custom_state, resovled_return_url)

        # The authorization request config is needed regardless if using the app-level or tenant-level Authorize URL.
        oauth_config = OAuthAuthorizeUrlConfig(
            client_id=client_id,
            redirect_uri=redirect_uri,
            code_verifier=login_state.code_verifier,
            scopes=scopes,
            state=login_state.state,
            default_tenant_custom_domain=default_tenant_custom_domain,
            default_tenant_name=default_tenant_name,
            tenant_custom_domain=tenant_custom_domain,
            tenant_name=tenant_name,
            is_application_custom_domain_active=is_application_custom_domain_active,
            wristband_application_vanity_domain=wristband_application_vanity_domain,
        )

        # Determine whether to use the root domain for the login state cookie.
        cookie_domain: Optional[str] = self._resolve_login_state_cookie_domain(
            application_authorization_requests_enabled, parse_tenant_from_root_domain
        )

        # In the event we cannot determine either a tenant custom domain or subdomain, send the user to app-level login.
        if not any(
            [
                tenant_custom_domain,
                tenant_name,
                default_tenant_custom_domain,
                default_tenant_name,
            ]
        ):
            if application_authorization_requests_enabled:
                # Send users to the app-level Authorize Endpoint with a login state cookie instead of the login URL.
                app_authorize_url: str = self._get_app_level_authorization_url(
                    wristband_application_vanity_domain, self._get_authorization_url_params(request, oauth_config)
                )
                return self._create_authorize_response(
                    request, app_authorize_url, login_state, dangerously_disable_secure_cookies, cookie_domain
                )

            # For the app-level login URL scenario, we don't touch any login state cookies.
            app_login_url: str = self._get_app_level_login_url(
                wristband_application_vanity_domain, client_id, custom_application_login_page_url, resovled_return_url
            )
            app_login_response: Response = RedirectResponse(url=app_login_url, status_code=302)
            app_login_response.headers["Cache-Control"] = "no-store"
            app_login_response.headers["Pragma"] = "no-cache"
            return app_login_response

        # Create the tenant-level Wristband Authorize Endpoint URL which the user will get redirected to.
        tenant_authorize_url: str = self._get_tenant_level_authorization_url(
            self._get_authorization_url_params(request, oauth_config), oauth_config
        )
        return self._create_authorize_response(
            request, tenant_authorize_url, login_state, dangerously_disable_secure_cookies, cookie_domain
        )

    #################################
    #  CALLBACK
    #################################

    async def callback(
        self,
        request: Request,
        resolve_redirect_url: Callable[[Request, CallbackData], Union[str, Awaitable[str]]],
    ) -> CallbackResult:
        """
        Handles the OAuth2 callback from Wristband. Exchanges the authorization code for tokens
        and retrieves user information for the authenticated user.

        The incoming FastAPI request can include Wristband-specific query parameters:
        - code: The authorization code returned from Wristband after a successful login.
        - error: An error identifier indicating a problem occurred during login.
        - error_description: A human-readable explanation of the error that occurred.
        - state: The original state value sent during the authorization request, used to validate the response.
        - tenant_custom_domain: The tenant's custom domain, if defined. If a redirect to the Login Endpoint
          is needed, this value should be passed along in the redirect.
        - tenant_name: The tenant's name. Used when redirecting to the Login Endpoint in setups
          that don't rely on tenant subdomains or custom domains.

        The result always contains a ready-made redirect response with the login state cookie already cleared:
        - When the callback completes, the response redirects to the URL returned by resolve_redirect_url.
        - When a redirect is required, resolve_redirect_url is not called, and the response redirects to your
          Login Endpoint.

        Args:
            request (Request): The FastAPI request object containing the callback query parameters.
            resolve_redirect_url (Callable): A function that receives the request and the callback data, and
                returns the URL to send the user to after a successful login. The URL can be absolute or a relative
                path (e.g. "/home"). It can be a regular function or an async function.

        Returns:
            CallbackResult: The callback result. It always contains a redirect response with the login state
            cookie already cleared. A CompletedCallbackResult also contains the callback_data needed to create
            a session. A RedirectRequiredCallbackResult also contains the reason the redirect is required.

        Raises:
            TypeError: If resolve_redirect_url is not a function, or if it doesn't return a non-empty URL.
            WristbandError: If an error occurs during the callback handling.

        Example:
            ```python
            @router.get("/callback")
            async def callback(request: Request, session: Session = Depends(get_session)) -> Response:
                callback_result = await wristband_auth.callback(
                    request, lambda req, data: data.return_url or "<your_app_home_url>"
                )

                if isinstance(callback_result, RedirectRequiredCallbackResult):
                    return callback_result.response

                session.from_callback(callback_result.callback_data)
                return callback_result.response
            ```
        """

        # The redirect URL resolver is required to build the completed callback response.
        if not callable(resolve_redirect_url):
            raise TypeError("resolve_redirect_url must be a function")

        # Fetch our SDK configs
        application_authorization_requests_enabled = (
            await self._config_resolver.get_application_authorization_requests_enabled()
        )
        dangerously_disable_secure_cookies = self._config_resolver.get_dangerously_disable_secure_cookies()
        login_url = await self._config_resolver.get_login_url()
        parse_tenant_from_root_domain = await self._config_resolver.get_parse_tenant_from_root_domain()
        token_expiration_buffer = self._config_resolver.get_token_expiration_buffer()
        trust_proxy_headers = self._config_resolver.get_trust_proxy_headers()

        # Extract and validate Query Params from wristband callback
        code: Optional[str] = self._assert_single_param(request, "code")
        param_state: Optional[str] = self._assert_single_param(request, "state")
        error: Optional[str] = self._assert_single_param(request, "error")
        error_description: Optional[str] = self._assert_single_param(request, "error_description")
        tenant_custom_domain_param: Optional[str] = self._assert_single_param(request, "tenant_custom_domain")

        if not param_state or not isinstance(param_state, str):
            raise TypeError("Invalid query parameter [state] passed from Wristband during callback")
        if code and not isinstance(code, str):
            raise TypeError("Invalid query parameter [code] passed from Wristband during callback")
        if error and not isinstance(error, str):
            raise TypeError("Invalid query parameter [error] passed from Wristband during callback")
        if error_description and not isinstance(error_description, str):
            raise TypeError("Invalid query parameter [error_description] passed from Wristband during callback")
        if tenant_custom_domain_param and not isinstance(tenant_custom_domain_param, str):
            raise TypeError("Invalid query parameter [tenant_custom_domain] passed from Wristband during callback")

        # An invalid tenant custom domain is skipped over rather than failing the callback.
        tenant_custom_domain_param = await self._resolve_valid_tenant_custom_domain(tenant_custom_domain_param or "")

        # Resolve and validate tenant name
        resolved_tenant_name: str = self._resolve_tenant_name(
            request, parse_tenant_from_root_domain, trust_proxy_headers
        )
        if not resolved_tenant_name:
            if parse_tenant_from_root_domain:
                raise WristbandError("missing_tenant_subdomain", "Callback request URL is missing a tenant subdomain")
            else:
                raise WristbandError("missing_tenant_name", "Callback request is missing the [tenant_name] param")

        # Build the tenant login URL in case we need to redirect
        if parse_tenant_from_root_domain:
            tenant_login_url: str = self._tenant_placeholder_pattern.sub(resolved_tenant_name, login_url)
        else:
            tenant_login_url = f"{login_url}?tenant_name={resolved_tenant_name}"

        # If the tenant_custom_domain is set, add that query param
        if tenant_custom_domain_param:
            # If we already used "?" above, use "&"" instead
            connector: Literal["&", "?"] = "&" if "?" in tenant_login_url else "?"
            tenant_login_url = f"{tenant_login_url}{connector}tenant_custom_domain={tenant_custom_domain_param}"

        # The login state cookie is cleared on every redirect response, if it exists.
        login_state_cookie_name, login_state_cookie_val = self._get_login_state_cookie(request)

        # Clear with the same Domain that login() set the cookie with, otherwise the browser won't delete it.
        cookie_domain: Optional[str] = self._resolve_login_state_cookie_domain(
            application_authorization_requests_enabled, parse_tenant_from_root_domain
        )

        def redirect_required(reason: CallbackFailureReason) -> RedirectRequiredCallbackResult:
            return RedirectRequiredCallbackResult(
                type=CallbackResultType.REDIRECT_REQUIRED,
                reason=reason,
                response=self._create_callback_redirect_response(
                    tenant_login_url, login_state_cookie_name, dangerously_disable_secure_cookies, cookie_domain
                ),
            )

        # No valid cookie, we cannot verify the request
        if not login_state_cookie_val:
            return redirect_required(CallbackFailureReason.MISSING_LOGIN_STATE)

        # A login state cookie that can't be decrypted (tampered, expired, or encrypted with another secret)
        # can't be trusted, so the user is sent back to login instead of failing the callback.
        login_state: Optional[LoginState] = self._decrypt_login_state(login_state_cookie_val)
        if login_state is None:
            return redirect_required(CallbackFailureReason.INVALID_LOGIN_STATE)

        # Validate the state from the cookie matches the incoming state param
        if param_state != login_state.state:
            return redirect_required(CallbackFailureReason.INVALID_LOGIN_STATE)

        if error:
            # If we specifically got a 'login_required' error, go back to the login
            if error.lower() == "login_required":
                return redirect_required(CallbackFailureReason.LOGIN_REQUIRED)
            # Otherwise raise an exception
            raise WristbandError(error, error_description or "")

        if code is None:
            raise ValueError("Invalid query parameter [code] passed from Wristband during callback")

        try:
            # Call Wristband Token API
            token_response: WristbandTokenResponse = await self._wristband_api.get_tokens(
                code=code,
                redirect_uri=login_state.redirect_uri,
                code_verifier=login_state.code_verifier,
            )

            # Call Wristband Userinfo API
            userinfo: UserInfo = await self._wristband_api.get_userinfo(token_response.access_token)
        except InvalidGrantError:
            return redirect_required(CallbackFailureReason.INVALID_GRANT)

        # Calculate token expiration buffer
        expires_in = token_response.expires_in - token_expiration_buffer
        expires_at = int((time.time() + expires_in) * 1000)

        # Prevent open redirects by validating the return_url against allowed hosts.
        validated_return_url: Optional[str] = self._validate_return_url(
            request,
            login_state.return_url,
            resolved_tenant_name,
            application_authorization_requests_enabled,
            trust_proxy_headers,
            parse_tenant_from_root_domain,
        )

        callback_data = CallbackData(
            access_token=token_response.access_token,
            id_token=token_response.id_token,
            expires_at=expires_at,
            expires_in=expires_in,
            tenant_name=resolved_tenant_name,
            user_info=userinfo,
            custom_state=login_state.custom_state,
            refresh_token=token_response.refresh_token,
            return_url=validated_return_url,
            tenant_custom_domain=tenant_custom_domain_param or None,
        )

        # Let the application decide where to send the user after a successful login.
        redirect_url = resolve_redirect_url(request, callback_data)
        if inspect.isawaitable(redirect_url):
            redirect_url = await redirect_url
        if not isinstance(redirect_url, str) or not redirect_url.strip():
            raise TypeError("resolve_redirect_url must return a non-empty URL")

        return CompletedCallbackResult(
            type=CallbackResultType.COMPLETED,
            callback_data=callback_data,
            response=self._create_callback_redirect_response(
                redirect_url, login_state_cookie_name, dangerously_disable_secure_cookies, cookie_domain
            ),
        )

    #################################
    #  LOGOUT
    #################################

    async def logout(self, request: Request, config: LogoutConfig = LogoutConfig()) -> Response:
        """
        Logs the user out by revoking their refresh token (if provided) and constructing a redirect
        URL to Wristband's Logout Endpoint.

        Args:
            request (Request): The FastAPI request object containing user session or token data.
            config (LogoutConfig, optional): Optional configuration parameters for the logout process,
            such as a custom return URL or tenant name.

        Returns:
            Response: A FastAPI redirect response to Wristband's Logout Endpoint.

        Raises:
            ValueError: If the [state] logout config exceeds 512 characters.
        """

        # Validate the logout config before doing anything, so an invalid config never revokes the refresh token.
        if config.state and len(config.state) > self._state_param_char_max_len:
            raise ValueError(f"The [state] logout config cannot exceed {self._state_param_char_max_len} characters.")

        # Fetch our SDK configs
        application_authorization_requests_enabled = (
            await self._config_resolver.get_application_authorization_requests_enabled()
        )
        client_id = self._config_resolver.get_client_id()
        custom_application_login_page_url = await self._config_resolver.get_custom_application_login_page_url()
        fallback_login_url = await self._config_resolver.get_fallback_login_url()
        is_application_custom_domain_active = await self._config_resolver.get_is_application_custom_domain_active()
        login_url = await self._config_resolver.get_login_url()
        parse_tenant_from_root_domain = await self._config_resolver.get_parse_tenant_from_root_domain()
        trust_proxy_headers = self._config_resolver.get_trust_proxy_headers()
        wristband_application_vanity_domain = self._config_resolver.get_wristband_application_vanity_domain()

        # Revoke refresh token, if present
        if config.refresh_token:
            try:
                await self._wristband_api.revoke_refresh_token(config.refresh_token)
            except Exception as e:
                # No need to block logout execution if revoking fails
                _logger.warning(f"Revoking the refresh token failed during logout: {e}")

        # Get host and determine tenant name
        tenant_name: str = self._resolve_tenant_name(request, parse_tenant_from_root_domain, trust_proxy_headers)
        tenant_custom_domain: str = await self._resolve_valid_tenant_custom_domain(
            self._resolve_tenant_custom_domain_param(request)
        )
        config_tenant_custom_domain: str = to_safe_domain_name(config.tenant_custom_domain)
        config_tenant_name: str = to_safe_tenant_name(config.tenant_name)

        separator: Literal[".", "-"] = "." if is_application_custom_domain_active else "-"
        redirect_url = f"&redirect_url={quote(config.redirect_url, safe='')}" if config.redirect_url else ""
        state = f"&state={quote(config.state, safe='')}" if config.state else ""
        logout_path = f"/api/v1/logout?client_id={client_id}{redirect_url}{state}"

        # make response to return to client
        res = RedirectResponse(url=request.url, status_code=302)
        res.headers["Cache-Control"] = "no-store"
        res.headers["Pragma"] = "no-cache"

        # Domain priority order resolution:
        # 1) If the LogoutConfig has a tenant custom domain explicitly defined, use that.
        if config_tenant_custom_domain:
            res.headers["Location"] = f"https://{config_tenant_custom_domain}{logout_path}"
            return res

        # 2) If the LogoutConfig has a tenant name defined, then use that.
        if config_tenant_name:
            res.headers["Location"] = (
                f"https://{config_tenant_name}{separator}{wristband_application_vanity_domain}{logout_path}"
            )
            return res

        # 3) If the tenant_custom_domain query param exists, then use that.
        if tenant_custom_domain:
            res.headers["Location"] = f"https://{tenant_custom_domain}{logout_path}"
            return res

        # 4a) If tenant subdomains are enabled, get the tenant name from the host.
        # 4b) Otherwise, if tenant subdomains are not enabled, then look for it in the tenant_name query param.
        if tenant_name:
            res.headers["Location"] = (
                f"https://{tenant_name}{separator}{wristband_application_vanity_domain}{logout_path}"
            )
            return res

        # 5) First try falling back to the logout redirect URL (if the LogoutConfig has it) when tenant
        # cannot be resolved.
        if config.redirect_url:
            res.headers["Location"] = config.redirect_url
            return res

        # 6) If app-level authorization requests are enabled, redirect to the appropriate Login Endpoint to start
        # a new app-level Authorize Endpoint flow. The login URL can't be used if its tenant placeholder can't be
        # filled in, so use the fallback login URL in that case.
        if application_authorization_requests_enabled:
            res.headers["Location"] = (
                fallback_login_url if self._tenant_placeholder_pattern.search(login_url) else login_url
            )
            return res

        # 7a) If a custom page URL is set, fallback to that Application-Level Login when tenant cannot be resolved.
        # 7b) Finally, fallback to the Wristband-hosted Application-Level Login Page when tenant cannot be resolved.
        res.headers["Location"] = self._get_app_level_login_url(
            wristband_application_vanity_domain, client_id, custom_application_login_page_url
        )
        return res

    #################################
    #  REFRESH TOKEN IF EXPIRED
    #################################

    async def refresh_token_if_expired(
        self, refresh_token: Optional[str], expires_at: Optional[int]
    ) -> Optional[TokenData]:
        """
        Checks if the user's access token has expired and refreshes the token, if necessary.

        Args:
            refresh_token (Optional[str]): The refresh token used to obtain a new access token.
            expires_at (Optional[int]): Unix timestamp in milliseconds indicating when the current access token expires.

        Returns:
            Optional[TokenData]: The refreshed token data if a new token was obtained, otherwise None.
        """

        # Fetch our SDK configs
        token_expiration_buffer = self._config_resolver.get_token_expiration_buffer()

        if not refresh_token or not refresh_token.strip():
            raise TypeError("Refresh token must be a valid string")
        if expires_at is None or expires_at < 0:
            raise TypeError("The expiresAt field must be an integer greater than or equal to 0")

        # Nothing to do here if the access token is still valid
        if int(datetime.now().timestamp() * 1000) < expires_at:
            return None

        # Retrying on transient failures (5xx errors, network errors) is already handled one
        # layer down by WristbandApiClient -- see with_retry() in retry.py. By the time an
        # error surfaces here, retries (if any applied) have already been exhausted.
        try:
            token_response: WristbandTokenResponse = await self._wristband_api.refresh_token(refresh_token)

            # Calculate token expiration buffer
            expires_in = token_response.expires_in - token_expiration_buffer
            expires_at = int((time.time() + expires_in) * 1000)

            return TokenData(
                access_token=token_response.access_token,
                id_token=token_response.id_token,
                expires_in=expires_in,
                expires_at=expires_at,
                refresh_token=token_response.refresh_token,
            )
        except InvalidGrantError as e:
            # Do not retry, bail immediately
            raise WristbandError("invalid_refresh_token", e.error_description or "Invalid Refresh Token")
        except httpx2.HTTPStatusError as e:
            # Any remaining 4xx error also indicates an invalid refresh token.
            if 400 <= e.response.status_code < 500:
                try:
                    error_description = e.response.json().get("error_description", "Invalid Refresh Token")
                except Exception:
                    error_description = "Invalid Refresh Token"
                raise WristbandError("invalid_refresh_token", error_description)
            raise WristbandError("unexpected_error", "Unexpected Error")
        except Exception:
            raise WristbandError("unexpected_error", "Unexpected Error")

    #################################
    #  SESSION AUTH DEPENDENCY
    #################################

    def create_session_auth_dependency(
        self,
        csrf_header_name: str = "X-CSRF-TOKEN",
    ) -> Callable[[Request], Awaitable[Session]]:
        """
        Creates a session authentication dependency for this WristbandAuth instance.

        CSRF tokens are validated when CSRF protection is enabled on the SessionMiddleware
        (SessionMiddleware(enable_csrf_protection=True)), so one setting turns on both CSRF
        token generation and validation.

        Args:
            csrf_header_name: The HTTP header name to read the CSRF token from, if CSRF protection
                is enabled (default: "X-CSRF-TOKEN")

        Returns:
            An async dependency function for FastAPI route protection.

        Raises:
            RuntimeError: If SessionMiddleware is not registered in the application.
            HTTPException: 401 if the session is not authenticated or token refresh fails.
            HTTPException: 403 if CSRF validation fails (when CSRF protection is enabled on the SessionMiddleware).

        Example:
            ```python
            app.add_middleware(SessionMiddleware, secret_key="...", enable_csrf_protection=True)

            session_auth = wristband_auth.create_session_auth_dependency(csrf_header_name="X-CSRF-TOKEN")

            @app.get("/protected")
            async def protected_route(session: Session = Depends(session_auth)):
                return { "user_id": session.user_id }
            ```
        """

        async def require_session_auth(request: Request) -> Session:
            """Session authentication dependency for routes."""
            _logger.debug(f"Executing session auth for: {request.method} {request.url.path}...")
            return await self._validate_session_auth(request, csrf_header_name)

        return require_session_auth

    #####################################################
    #  JWT AUTH DEPENDENCY
    #####################################################

    def create_jwt_auth_dependency(
        self, jwks_cache_max_size: Optional[int] = None, jwks_cache_ttl: Optional[int] = None
    ) -> Callable[[Request], Awaitable[JWTAuthResult]]:
        """
        Creates a JWT authentication dependency for FastAPI routes.

        This dependency validates Bearer tokens in the Authorization header using
        Wristband's JWKS endpoint. The JWT validator is lazily initialized on the
        first request and cached for the lifetime of the application.

        Args:
            jwks_cache_max_size: Maximum number of JWKS to cache. Defaults to 20 if not specified.
            jwks_cache_ttl: Time-to-live for cached JWKS in milliseconds. If not specified,
                           keys stay cached until evicted by size.

        Returns:
            A callable dependency that returns a JWTAuthResult containing the decoded
            payload and raw token string.

        Raises:
            HTTPException: 401 if the token is missing, malformed, invalid, or expired.

        Example:
            ```python
            require_jwt_auth = wristband_auth.create_jwt_auth_dependency()

            @app.get("/protected")
            async def protected_route(auth: JWTAuthResult = Depends(require_jwt_auth)):
                user_id = auth.payload.sub
                raw_token = auth.jwt
                return { "user_id": user_id }
            ```
        """
        # Capture config in closure
        cache_max_size = jwks_cache_max_size
        cache_ttl = jwks_cache_ttl

        async def require_jwt_auth(request: Request) -> JWTAuthResult:
            _logger.debug(f"Executing JWT auth for: {request.method} {request.url.path}...")
            return await self._validate_jwt_auth(request, cache_max_size, cache_ttl)

        return require_jwt_auth

    #####################################################
    #  MULTI-STRATEGY AUTH DEPENDENCY
    #####################################################

    def create_auth_dependency(
        self,
        strategies: List[AuthStrategy],
        session_config: Optional[SessionAuthConfig] = None,
        jwt_config: Optional[JWTAuthConfig] = None,
    ) -> Callable[[Request], Awaitable[AuthResult]]:
        """
        Creates a multi-strategy authentication dependency that tries strategies in order.

        Use this when you need to support multiple authentication methods (e.g., sessions for
        web apps and JWT tokens for API clients or automated testing). Each request is expected
        to carry one credential or the other.

        Strategies are checked in order. A strategy is skipped when the request doesn't carry its
        credential: no session cookie for SESSION, or no Authorization header for JWT. When a
        credential is present but fails, the request is rejected right away, and later strategies
        aren't tried. When every strategy is skipped, the request is rejected with a 401.

        Args:
            strategies: List of auth strategies to try in order (e.g., [AuthStrategy.SESSION, AuthStrategy.JWT])
            session_config: Configuration for session authentication (optional, only used with AuthStrategy.SESSION)
            jwt_config: Configuration for JWT authentication (optional, only used with AuthStrategy.JWT)

        Returns:
            A callable dependency that returns AuthResult indicating which strategy succeeded
            and containing the appropriate authentication data.

        Raises:
            ValueError: If strategies list is empty, contains invalid strategies, or contains
                        invalid strategy-specific configuration values.
            HTTPException: 401 if the first credential present fails authentication or token refresh,
                or if the request carries no credential for any strategy.
            HTTPException: 403 if the SESSION strategy's CSRF validation fails.

        Example:
            ```python
                    from wristband.fastapi_auth import AuthStrategy, SessionAuthConfig, JWTAuthConfig

                    # SESSION or JWT, whichever credential the request carries
                    require_auth = wristband_auth.create_auth_dependency(
                        strategies=[AuthStrategy.SESSION, AuthStrategy.JWT],
                        session_config=SessionAuthConfig(csrf_header_name="X-CSRF-TOKEN"),
                        jwt_config=JWTAuthConfig(
                            jwks_cache_max_size=50
                        )
                    )

                    @app.get("/protected")
                    async def protected(auth: AuthResult = Depends(require_auth)):
                        # Handle different auth strategies
                        if auth.strategy == AuthStrategy.SESSION:
                            user_id = auth.session.user_id
                        elif auth.strategy == AuthStrategy.JWT:
                            user_id = auth.jwt_result.payload.sub

                        return {"user_id": user_id, "auth_method": auth.strategy.value}
            ```
        """
        # Validate that at least one strategy is provided
        if not strategies:
            raise ValueError("At least one authentication strategy must be provided")

        # Validate no duplicates
        if len(strategies) != len(set(strategies)):
            raise ValueError("Duplicate authentication strategies are not allowed")

        # Runtime validation: ensure all strategies are AuthStrategy enum members
        # Run here during dependency creation instead of on every request.
        for strategy in strategies:
            if not isinstance(strategy, AuthStrategy):
                raise ValueError(f"Invalid authentication strategy: {strategy}.")

        async def require_auth(request: Request) -> AuthResult:
            """Multi-strategy authentication dependency."""
            _logger.debug(f"Executing multi-strategy auth for: {request.method} {request.url.path}...")

            # Check the strategies in the order specified
            for strategy in strategies:
                # Skip to the next strategy when the request doesn't carry this strategy's credential.
                if not self._has_credential(request, strategy):
                    _logger.debug(f"Skipping {strategy.value} authentication: no credential in the request")
                    continue

                # The credential is present, so its result is final: later strategies aren't tried.
                # A failure raises an HTTPException (401, or 403 for CSRF) that ends the request.
                if strategy == AuthStrategy.SESSION:
                    _logger.debug("Trying SESSION authentication...")
                    csrf_header = (session_config or {}).get("csrf_header_name", "X-CSRF-TOKEN")
                    session = await self._validate_session_auth(request, csrf_header)
                    return AuthResult(strategy=AuthStrategy.SESSION, session=session)

                _logger.debug("Trying JWT authentication...")
                jwks_cache_max_size = (jwt_config or {}).get("jwks_cache_max_size")
                jwks_cache_ttl = (jwt_config or {}).get("jwks_cache_ttl")
                jwt_result = await self._validate_jwt_auth(request, jwks_cache_max_size, jwks_cache_ttl)
                return AuthResult(strategy=AuthStrategy.JWT, jwt_result=jwt_result)

            # Every strategy was skipped because the request carried no credentials.
            _logger.debug("No authentication credentials found for any strategy")
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED)

        return require_auth

    #####################################################
    #  HELPER METHODS
    #####################################################

    def _resolve_tenant_custom_domain_param(self, request: Request) -> str:
        tenant_custom_domain_param = request.query_params.getlist("tenant_custom_domain")

        if tenant_custom_domain_param and len(tenant_custom_domain_param) > 1:
            raise TypeError("More than one [tenant_custom_domain] query parameter was encountered")

        return tenant_custom_domain_param[0] if tenant_custom_domain_param else ""

    async def _resolve_valid_tenant_custom_domain(self, tenant_custom_domain: str) -> str:
        """
        Resolves a tenant custom domain to itself when it is verified and belongs to your
        Wristband application. Resolves to an empty string otherwise, so the caller skips
        over it and falls through to the next domain in its resolution precedence order.

        Args:
            tenant_custom_domain: The tenant custom domain to validate.

        Returns:
            The tenant custom domain when valid, otherwise an empty string.
        """
        # Skip the API call for anything that isn't a valid domain name.
        if not to_safe_domain_name(tenant_custom_domain):
            return ""

        is_valid = await self._wristband_api.validate_tenant_custom_domain(tenant_custom_domain)
        return tenant_custom_domain if is_valid else ""

    def _get_request_host(self, request: Request, trust_proxy_headers: bool) -> str:
        """
        Resolves the host the browser used for the incoming request, including any port.

        By default, only the Host header is used. When trust_proxy_headers is enabled, the first value of the
        X-Forwarded-Host header is used instead, falling back to the Host header. It should only be enabled
        when the application runs behind a reverse proxy that sets or overwrites X-Forwarded-Host, since
        clients can send the header themselves.

        Returns an empty string if no host can be determined.
        """
        if trust_proxy_headers:
            # Proxies may provide a comma-separated list of forwarded hosts.
            forwarded_host = (request.headers.get("x-forwarded-host") or "").split(",")[0].strip()

            if forwarded_host:
                return forwarded_host

        return request.headers.get("host") or ""

    def _resolve_tenant_name(
        self, request: Request, parse_tenant_from_root_domain: Optional[str], trust_proxy_headers: bool
    ) -> str:
        """
        Resolves the tenant name from the tenant subdomain or the tenant_name query param. Anything that
        isn't a valid DNS label resolves to an empty string, as if no tenant name was passed, since the
        tenant name becomes part of the Wristband URL host.
        """
        if parse_tenant_from_root_domain and parse_tenant_from_root_domain.strip():
            host = self._get_request_host(request, trust_proxy_headers)

            # Strip off the port if it exists
            hostname = host.split(":")[0]

            # Extract everything after the first dot
            if "." not in hostname:
                return ""

            root_domain = hostname[hostname.index(".") + 1 :]

            # Check if the root domain matches
            if root_domain != parse_tenant_from_root_domain:
                return ""

            # Extract subdomain (everything before the first dot)
            subdomain: str = hostname[: hostname.index(".")]
            return to_safe_tenant_name(subdomain)

        tenant_name_param_list = request.query_params.getlist("tenant_name")
        if len(tenant_name_param_list) > 1:
            raise TypeError("More than one [tenant_name] query parameter was encountered")

        return to_safe_tenant_name(tenant_name_param_list[0] if tenant_name_param_list else "")

    def _resolve_return_url(self, request: Request, return_url: Optional[str] = None) -> Optional[str]:
        """
        Resolve the return URL source (if any). The return URL is kept at any length in the login state cookie.
        It's only dropped when it has to go in the app-level login URL's state param (see _get_app_level_login_url).
        """
        return_url_list = request.query_params.getlist("return_url")
        if len(return_url_list) > 1:
            raise TypeError("More than one [return_url] query parameter was encountered")

        # LoginConfig takes precedence over the request query param for return URLs.
        return return_url or (return_url_list[0] if return_url_list else None)

    def _get_request_protocol(self, request: Request) -> str:
        """
        Resolves the protocol the browser used for the incoming request.

        The protocol comes from the request URL's scheme, which follows the ASGI server's own
        proxy settings. TLS often terminates at a reverse proxy or hosting platform, so the
        connection from the proxy to FastAPI can be plain HTTP even when the browser used HTTPS.
        Uvicorn applies X-Forwarded-Proto to the scheme only for proxies it trusts, which by
        default is a proxy on the same machine. A proxy elsewhere must be trusted through
        Uvicorn's --forwarded-allow-ips setting. X-Forwarded-Proto is not read here, since
        clients can send the header themselves.

        This value is used only to validate the post-callback return_url, not to make
        access-control decisions.
        """
        return "https" if request.url.scheme == "https" else "http"

    def _resolve_absolute_return_url(self, return_url: str, request_origin: str, protocol: str) -> Optional[str]:
        """
        Resolves a return_url to an absolute URL with the same host a browser would redirect to.

        Browsers parse URLs per the WHATWG URL Standard, which urllib does not follow. Browsers
        strip leading/trailing control characters and spaces, drop tabs and newlines, treat
        backslashes as forward slashes, and treat two or more slashes after the scheme (or at the
        start of a relative URL) as the start of the host. Without this normalization, URLs such as
        "////evil.com", "https:///evil.com", and "/\\evil.com" would look like same-host paths to
        urllib while browsers would redirect to evil.com.

        Returns the absolute URL, or None if its scheme doesn't match the request protocol.
        """
        url = self._url_tab_or_newline_pattern.sub("", return_url.strip(self._url_c0_control_or_space))
        url = url.replace("\\", "/")

        scheme_match = self._url_scheme_pattern.match(url)
        if scheme_match:
            if scheme_match.group(1).lower() != protocol:
                return None
            url = url[scheme_match.end() :]

        # Browsers ignore any extra slashes before the host. This is resolved without urljoin(),
        # which would treat an empty host as relative and fall back to the request origin's host.
        if url.startswith("//"):
            return f"{protocol}://{url.lstrip('/')}"

        # Anything else is a path relative to the request origin.
        return urljoin(request_origin, url)

    def _validate_return_url(
        self,
        request: Request,
        return_url: Optional[str],
        tenant_name: str,
        application_authorization_requests_enabled: bool,
        trust_proxy_headers: bool,
        parse_tenant_from_root_domain: Optional[str] = None,
    ) -> Optional[str]:
        """
        Validates the return_url that the auth callback could potentially redirect the browser
        to after a successful login, preventing open redirects.

        An attacker can supply an arbitrary return_url through a crafted login link. The
        return_url hostname must match either the hostname that served this request or the
        configured root domain, so an external host is rejected independently of the
        protocol check. The protocol check additionally requires the return_url to use the
        same scheme as the incoming request as resolved by _get_request_protocol, which blocks
        downgrades such as HTTPS to HTTP when that protocol is resolved correctly.

        This helper does not perform the redirect. The validated URL is returned to the
        application through the callback result, and the application decides whether and
        how to use it. Because applications commonly pass it straight to a redirect, this
        validation is the main safeguard against open redirects, not an optional extra.

        Returns the validated URL, or None if the return_url is missing, malformed, or
        points to a host that isn't allowed.
        """
        # Safety check: a tenant name is required for validation.
        if not tenant_name:
            raise WristbandError("missing_tenant_name", "Tenant name is required to validate return_url")

        # A return URL is optional during login.
        if not return_url:
            return None

        host = self._get_request_host(request, trust_proxy_headers)

        # Without a host, the request origin cannot be established safely.
        if not host:
            return None

        try:
            # Resolve the incoming request's protocol, accounting for reverse proxies.
            protocol = self._get_request_protocol(request)

            # Parse the request origin rather than splitting the host on colons,
            # which would mishandle IPv6 addresses and ports.
            request_origin = f"{protocol}://{host}"
            request_hostname = urlsplit(request_origin).hostname

            # Resolve relative return URLs against the incoming request origin.
            # Absolute URLs ignore the base.
            absolute_return_url = self._resolve_absolute_return_url(return_url, request_origin, protocol)
            if absolute_return_url is None:
                return None

            url = urlsplit(absolute_return_url)

            # Accessing the port validates it, so malformed ports are rejected.
            port = url.port

            # Only allow redirects to the configured root domain or the exact
            # hostname that served this request, using the same protocol.
            # This rejects external hosts and HTTP/HTTPS protocol downgrades.
            if (
                url.scheme != protocol
                or not url.hostname
                or (url.hostname != parse_tenant_from_root_domain and url.hostname != request_hostname)
            ):
                return None

            # When authorization requests are enabled, rewrite a return URL
            # targeting the root domain to the resolved tenant's subdomain,
            # preserving the remaining URL components.
            if (
                parse_tenant_from_root_domain
                and application_authorization_requests_enabled
                and url.hostname == parse_tenant_from_root_domain
            ):
                userinfo, at_sign, _ = url.netloc.rpartition("@")
                port_suffix = f":{port}" if port is not None else ""
                netloc = f"{userinfo}{at_sign}{tenant_name}.{url.hostname}{port_suffix}"
                return urlunsplit(url._replace(netloc=netloc))

            # Preserve the original URL when no tenant rewrite is necessary.
            return return_url
        except ValueError:
            # Malformed origins or return URLs are treated as unsafe.
            return None

    def _create_login_state(
        self,
        redirect_uri: str,
        custom_state: Optional[dict[str, Any]] = None,
        return_url: Optional[str] = None,
    ) -> LoginState:
        return LoginState(
            state=self._generate_random_string(),
            code_verifier=self._generate_random_string(64),
            redirect_uri=redirect_uri,
            return_url=return_url,
            custom_state=custom_state,
        )

    def _clear_login_state_cookie(
        self, res: Response, cookie_name: str, dangerously_disable_secure_cookies: bool, domain: Optional[str] = None
    ) -> None:
        res.set_cookie(
            key=cookie_name,
            value="",
            path="/",
            httponly=True,
            samesite="lax",
            max_age=0,
            secure=not dangerously_disable_secure_cookies,
            domain=domain,
        )

    def _create_callback_redirect_response(
        self,
        redirect_url: str,
        login_state_cookie_name: Optional[str],
        dangerously_disable_secure_cookies: bool,
        domain: Optional[str] = None,
    ) -> Response:
        """
        Creates the auth callback's redirect response and clears the login state cookie on it, if the
        cookie exists.
        """
        redirect_response = RedirectResponse(redirect_url, status_code=302)
        redirect_response.headers["Cache-Control"] = "no-store"
        redirect_response.headers["Pragma"] = "no-cache"

        if login_state_cookie_name:
            self._clear_login_state_cookie(
                res=redirect_response,
                cookie_name=login_state_cookie_name,
                dangerously_disable_secure_cookies=dangerously_disable_secure_cookies,
                domain=domain,
            )

        return redirect_response

    def _generate_random_string(self, length: int = 32) -> str:
        random_bytes = secrets.token_bytes(length)
        random_string = base64.urlsafe_b64encode(random_bytes).decode("utf-8")
        return random_string.rstrip("=")[:length]

    def _clear_oldest_login_state_cookie(
        self, request: Request, res: Response, dangerously_disable_secure_cookies: bool, domain: Optional[str] = None
    ) -> None:
        cookies = request.cookies
        login_cookie_names = [name for name in cookies if name.startswith(self._cookie_prefix)]

        if len(login_cookie_names) >= 3:
            timestamps = []
            for name in login_cookie_names:
                parts = name.split(self._login_state_cookie_separator)
                if len(parts) > 2:
                    timestamps.append(parts[2])

            newest_timestamps = sorted(timestamps, reverse=True)[:2]

            for cookie_name in login_cookie_names:
                parts = cookie_name.split(self._login_state_cookie_separator)
                if len(parts) > 2 and parts[2] not in newest_timestamps:
                    res.delete_cookie(
                        cookie_name,
                        httponly=True,
                        secure=not dangerously_disable_secure_cookies,
                        path="/",
                        domain=domain,
                    )

    def _encrypt_login_state(self, login_state: LoginState) -> str:
        encrypted_str = self._login_state_encryptor.encrypt(login_state.model_dump())

        if len(encrypted_str.encode("utf-8")) > 4096:
            raise TypeError("Login state cookie exceeds 4kB in size.")

        return encrypted_str

    def _create_login_state_cookie(
        self,
        res: Response,
        state: str,
        encrypted_login_state: str,
        disable_secure: bool = False,
        domain: Optional[str] = None,
    ) -> None:
        res.set_cookie(
            key=f"{self._cookie_prefix}{state}{self._login_state_cookie_separator}{str(int(1000 * time.time()))}",
            value=encrypted_login_state,
            max_age=self._login_state_cookie_max_age,
            path="/",
            secure=not disable_secure,
            httponly=True,
            samesite="lax",
            domain=domain,
        )

    def _resolve_login_state_cookie_domain(
        self, application_authorization_requests_enabled: bool, parse_tenant_from_root_domain: str
    ) -> Optional[str]:
        """
        Resolves the Domain attribute for the login state cookie. When application-level authorization
        requests are enabled with tenant subdomains, login can start on the root domain while the callback
        lands on a tenant subdomain, so the cookie must be scoped to the root domain. Every create, prune,
        and clear of the login state cookie must use this same value, or deletions won't match.
        """
        if application_authorization_requests_enabled and parse_tenant_from_root_domain:
            return f".{parse_tenant_from_root_domain}"
        return None

    def _generate_code_challenge(self, code_verifier: str) -> str:
        digest = hashlib.sha256(code_verifier.encode("utf-8")).digest()
        return base64.urlsafe_b64encode(digest).decode("utf-8").rstrip("=")

    def _get_authorization_url_params(self, request: Request, config: OAuthAuthorizeUrlConfig) -> dict[str, str]:
        login_hint_list = request.query_params.getlist("login_hint")
        if len(login_hint_list) > 1:
            raise TypeError("More than one [login_hint] query parameter was encountered")

        idp_hint_list = request.query_params.getlist("idp_hint")
        if len(idp_hint_list) > 1:
            raise TypeError("More than one [idp_hint] query parameter was encountered")

        # Assemble necessary query params for authorization request
        query_params: dict[str, str] = {
            "client_id": config.client_id,
            "redirect_uri": config.redirect_uri,
            "response_type": "code",
            "state": config.state,
            "scope": " ".join(config.scopes),
            "code_challenge": self._generate_code_challenge(config.code_verifier),
            "code_challenge_method": "S256",
            "nonce": self._generate_random_string(),
        }
        if login_hint_list:
            query_params["login_hint"] = login_hint_list[0]
        if idp_hint_list:
            query_params["idp_hint"] = idp_hint_list[0]

        return query_params

    def _get_tenant_level_authorization_url(self, params: dict[str, str], config: OAuthAuthorizeUrlConfig) -> str:
        # Separator changes to a period if using an app-level custom domain with tenant subdomains
        separator: Literal[".", "-"] = "." if config.is_application_custom_domain_active else "-"
        path_and_query: str = f"/api/v1/oauth2/authorize?{urlencode(params)}"
        # Domain priority order resolution:
        # 1)  tenant_custom_domain query param
        # 2a) tenant subdomain
        # 2b) tenant_name query param
        # 3)  default_tenant_custom_domain login config
        # 4)  default_tenant_name login config
        if config.tenant_custom_domain:
            return f"https://{config.tenant_custom_domain}{path_and_query}"
        if config.tenant_name:
            return (
                f"https://{config.tenant_name}"
                f"{separator}{config.wristband_application_vanity_domain}"
                f"{path_and_query}"
            )
        if config.default_tenant_custom_domain:
            return f"https://{config.default_tenant_custom_domain}{path_and_query}"

        # By this point, we know the tenant name has already resolved properly, so just return the default.
        return (
            f"https://{config.default_tenant_name}"
            f"{separator}{config.wristband_application_vanity_domain}"
            f"{path_and_query}"
        )

    def _get_app_level_authorization_url(self, vanity_domain: str, params: dict[str, str]) -> str:
        return f"https://{vanity_domain}/api/v1/oauth2/authorize?{urlencode(params)}"

    def _get_app_level_login_url(
        self,
        vanity_domain: str,
        client_id: str,
        custom_application_login_page_url: Optional[str] = None,
        return_url: Optional[str] = None,
    ) -> str:
        app_login_url: str = custom_application_login_page_url or f"https://{vanity_domain}/login"

        # Wristband limits the decoded state param to 512 characters, so the raw length is checked before encoding.
        if return_url and len(return_url) > self._state_param_char_max_len:
            _logger.debug(f"Return URL exceeds {self._state_param_char_max_len} characters and was dropped.")
            return_url = None

        state_param = f"&state={quote(return_url, safe='')}" if return_url else ""
        return f"{app_login_url}?client_id={client_id}{state_param}"

    def _create_authorize_response(
        self,
        request: Request,
        authorize_url: str,
        login_state: LoginState,
        dangerously_disable_secure_cookies: bool,
        cookie_domain: Optional[str],
    ) -> Response:
        """Creates the redirect response to a Wristband Authorize URL and sets the login state cookie on it."""
        authorize_response: Response = RedirectResponse(url=authorize_url, status_code=302)
        authorize_response.headers["Cache-Control"] = "no-store"
        authorize_response.headers["Pragma"] = "no-cache"

        # Clear any stale login state cookies and add a new one for the current request.
        self._clear_oldest_login_state_cookie(
            request, authorize_response, dangerously_disable_secure_cookies, cookie_domain
        )
        encrypted_login_state: str = self._encrypt_login_state(login_state)
        self._create_login_state_cookie(
            res=authorize_response,
            state=login_state.state,
            encrypted_login_state=encrypted_login_state,
            disable_secure=dangerously_disable_secure_cookies,
            domain=cookie_domain,
        )

        return authorize_response

    def _assert_single_param(self, request: Request, param: str) -> Optional[str]:
        values = request.query_params.getlist(param)
        if len(values) > 1:
            raise TypeError(f"Duplicate query parameter [{param}] passed from Wristband during callback")
        return values[0] if values else None

    def _get_login_state_cookie(self, request: Request) -> Tuple[Optional[str], Optional[str]]:
        cookies: dict[str, str] = request.cookies
        state: Optional[str] = request.query_params.get("state")
        param_state: str = state if state else ""

        matching_login_cookie_names: list[str] = [
            cookie_name
            for cookie_name in cookies
            if cookie_name.startswith(f"{self._cookie_prefix}{param_state}{self._login_state_cookie_separator}")
        ]

        if matching_login_cookie_names:
            cookie_name: str = matching_login_cookie_names[0]
            return cookie_name, cookies[cookie_name]

        return None, None

    def _decrypt_login_state(self, login_state_cookie: str) -> Optional[LoginState]:
        """
        Decrypts the login state cookie. Returns None if it can't be trusted: tampered, malformed, encrypted with
        a different secret, or older than the login state cookie's max age (1 hour), even if the browser still
        sent it.
        """
        try:
            login_state_dict = self._login_state_encryptor.decrypt(
                login_state_cookie, max_age=self._login_state_cookie_max_age
            )
            return LoginState(**login_state_dict)
        except (InvalidToken, ValueError, TypeError) as e:
            # JSON and Pydantic validation errors are both ValueErrors.
            _logger.debug(f"Failed to decrypt the login state cookie: {e}")
            return None

    def _get_jwt_validator(
        self, jwks_cache_max_size: Optional[int], jwks_cache_ttl: Optional[int]
    ) -> WristbandJwtValidator:
        """
        Lazy initialize and cache the JWT validator.

        The validator is created once on the first request and reused for all
        subsequent requests. Configuration is captured at dependency creation time.

        Args:
            jwks_cache_max_size: Maximum JWKS cache size (passed to validator config)
            jwks_cache_ttl: JWKS cache TTL in milliseconds (passed to validator config)

        Returns:
            The cached WristbandJwtValidator instance
        """
        if self._jwt_validator is None:
            config = WristbandJwtValidatorConfig(
                wristband_application_vanity_domain=self._config_resolver.get_wristband_application_vanity_domain(),
                jwks_cache_max_size=jwks_cache_max_size,
                jwks_cache_ttl=jwks_cache_ttl,
            )
            self._jwt_validator = create_wristband_jwt_validator(config)

        return self._jwt_validator

    def _has_credential(self, request: Request, strategy: AuthStrategy) -> bool:
        """
        Checks whether the request carries the credential for an auth strategy: a session cookie for
        SESSION, or an Authorization header for JWT. Only presence is checked, not validity.

        Raises:
            RuntimeError: If the strategy is SESSION and SessionMiddleware is not registered
        """
        if strategy == AuthStrategy.SESSION:
            # Ensure SessionMiddleware has attached a session to request.state
            if not hasattr(request.state, "session"):
                raise RuntimeError("Session not found. Ensure SessionMiddleware is registered in your app.")
            return bool(request.cookies.get(request.state.session.session_cookie_name))  # type: ignore[attr-defined]

        if strategy == AuthStrategy.JWT:
            return bool(request.headers.get("authorization"))

        return False

    async def _validate_session_auth(self, request: Request, csrf_header_name: str) -> Session:
        """
        Shared session validation logic used by both single and multi-strategy auth.

        Validates the session exists, is authenticated, passes CSRF checks (if CSRF protection
        is enabled on the SessionMiddleware), and automatically refreshes expired access tokens.

        Args:
            request: The FastAPI request object
            csrf_header_name: Name of the CSRF token header

        Returns:
            The validated and refreshed Session object

        Raises:
            RuntimeError: If SessionMiddleware is not registered
            HTTPException: 401 if not authenticated or token refresh fails
            HTTPException: 403 if CSRF validation fails
        """
        # Ensure SessionMiddleware has attached a session to request.state
        if not hasattr(request.state, "session"):
            raise RuntimeError("Session not found. Ensure SessionMiddleware is registered in your app.")

        # Check if the session contains an authenticated user
        if not request.state.session.is_authenticated:  # type: ignore[attr-defined]
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED)

        # Validate CSRF token if protection is enabled on the SessionMiddleware
        csrf_protection_enabled: bool = request.state.session.csrf_protection_enabled  # type: ignore[attr-defined]
        if csrf_protection_enabled and not is_csrf_token_valid(request, csrf_header_name):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN)

        refresh_token = request.state.session.refresh_token  # type: ignore[attr-defined]
        expires_at = request.state.session.expires_at  # type: ignore[attr-defined]
        if refresh_token is not None and expires_at is not None:
            try:
                # Attempt to refresh the access token if it has expired
                new_token_data: Optional[TokenData] = await self.refresh_token_if_expired(refresh_token, expires_at)

                # Update session with new tokens if refresh occurred
                if new_token_data:
                    request.state.session.access_token = new_token_data.access_token  # type: ignore[attr-defined]
                    request.state.session.refresh_token = new_token_data.refresh_token  # type: ignore[attr-defined]
                    request.state.session.expires_at = new_token_data.expires_at  # type: ignore[attr-defined]

            except Exception as e:
                # Log the error and return 401 for any token refresh failures
                _logger.exception(f"Session auth error during token refresh: {str(e)}")
                raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED)

        # Always save the session to update cookies (rolling session expiration)
        request.state.session.save()  # type: ignore[attr-defined]
        return cast(Session, request.state.session)  # type: ignore[attr-defined]

    async def _validate_jwt_auth(
        self, request: Request, jwks_cache_max_size: Optional[int], jwks_cache_ttl: Optional[int]
    ) -> JWTAuthResult:
        """
        Shared JWT validation logic used by both single and multi-strategy auth.

        Validates Bearer tokens from the Authorization header using Wristband's JWKS endpoint.

        Args:
            request: The FastAPI request object
            jwks_cache_max_size: Maximum number of JWKS to cache
            jwks_cache_ttl: Time-to-live for cached JWKS in milliseconds

        Returns:
            JWTAuthResult containing the decoded payload and raw token

        Raises:
            HTTPException: 401 if token is missing, invalid, or expired
        """
        # Get or lazily initialize the JWT validator (cached forever)
        jwt_validator = self._get_jwt_validator(jwks_cache_max_size, jwks_cache_ttl)

        # Extract the Authorization header
        auth_header = request.headers.get("authorization")
        if not auth_header:
            _logger.debug("JWT auth failed: Missing Authorization header")
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED)

        # Extract the Bearer token from the header. python-jwt raises a ValueError for a malformed or
        # non-Bearer header (e.g. "Basic abc"), which is an authentication failure, not a server error.
        try:
            token = jwt_validator.extract_bearer_token(auth_header)
        except ValueError:
            _logger.debug("JWT auth failed: Invalid Authorization header format. Expected 'Bearer <token>'")
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED)
        if not token:
            _logger.debug("JWT auth failed: Invalid Authorization header format. Expected 'Bearer <token>'")
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED)

        # Validate the JWT token
        result: JwtValidationResult = jwt_validator.validate(token)
        if not result.is_valid:
            _logger.debug("JWT auth failed: Invalid or expired token")
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED)

        # Return the decoded payload and raw token wrapped in JWTAuthResult
        payload = cast(JWTPayload, result.payload)
        return JWTAuthResult(jwt=token, payload=payload)
