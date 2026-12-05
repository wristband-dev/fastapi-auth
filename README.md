<div align="center">
  <a href="https://wristband.dev">
    <picture>
      <img src="https://assets.wristband.dev/images/email_branding_logo_v1.png" alt="Github" width="297" height="64">
    </picture>
  </a>
  <p align="center">
    Enterprise-ready auth that is secure by default, truly multi-tenant, and ungated for small businesses.
  </p>
  <p align="center">
    <b>
      <a href="https://wristband.dev">Website</a> • 
      <a href="https://docs.wristband.dev/">Documentation</a> • 
      <a href="https://docs.wristband.dev/llms.txt">LLMs.txt</a>
    </b>
  </p>
</div>

<br/>

---

<br/>

# Wristband Multi-Tenant Authentication SDK for FastAPI

[![PyPI package](https://img.shields.io/badge/pip%20install-wristband--fastapi--auth-brightgreen)](https://pypi.org/project/wristband-fastapi-auth/)
[![version number](https://img.shields.io/github/v/release/wristband-dev/fastapi-auth?color=green&label=version)](https://github.com/wristband-dev/fastapi-auth/releases)
[![License](https://img.shields.io/github/license/wristband-dev/fastapi-auth)](https://github.com/wristband-dev/fastapi-auth/blob/main/LICENSE)
[![Actions Status](https://github.com/wristband-dev/fastapi-auth/workflows/Test/badge.svg)](https://github.com/wristband-dev/fastapi-auth/actions)

Enterprise-ready authentication for multi-tenant [FastAPI applications](https://fastapi.tiangolo.com) using OAuth 2.1 and OpenID Connect standards.

<br>

## Overview

This SDK provides complete authentication integration with Wristband, including:

- **Login flow** - Redirect to Wristband and handle OAuth callbacks
- **Session management** - Encrypted cookie-based sessions with optional CSRF token protection
- **Token handling** - Automatic access token refresh and validation
- **Logout flow** - Token revocation and session cleanup
- **Multi-tenancy** - Support for tenant subdomains and custom domains

Learn more about Wristband's authentication patterns:

- [Backend Server Integration Pattern](https://docs.wristband.dev/docs/backend-server-integration)
- [Login Workflow In Depth](https://docs.wristband.dev/docs/login-workflow)

> **💡 Learn by Example**
>
> Want to see the SDK in action? Check out our [FastAPI demo application](#wristband-multi-tenant-fastapi-demo-app). The demo showcases real-world authentication patterns and best practices.

<br>

---

<br>

## Table of Contents

- [Migrating From Older SDK Versions](#migrating-from-older-sdk-versions)
- [Prerequisites](#prerequisites)
- [Installation](#installation)
- [Usage](#usage)
  - [1) Initialize the Auth SDK](#1-initialize-the-auth-sdk)
  - [2) Set Up Session Management](#2-set-up-session-management)
  - [3) Add Auth Endpoints](#3-add-auth-endpoints)
    - [Register Auth Endpoints](#register-auth-endpoints)
    - [Login Endpoint](#login-endpoint)
    - [Callback Endpoint](#callback-endpoint)
    - [Logout Endpoint](#logout-endpoint)
    - [Session Endpoint](#session-endpoint)
    - [Token Endpoint (Optional)](#token-endpoint-optional)
  - [4) Protect Your API Routes](#4-protect-your-api-routes)
    - [Set Up Authentication Dependency](#set-up-authentication-dependency)
  - [5) Use Your Access Token with APIs](#5-use-your-access-token-with-apis)
- [Auth Configuration Options](#auth-configuration-options)
  - [WristbandAuth()](#wristbandauth)
  - [WristbandAuth.discover()](#wristbandauthdiscover)
- [Auth API](#auth-api)
  - [login()](#login)
  - [callback()](#callback)
  - [logout()](#logout)
  - [refresh_token_if_expired()](#refresh_token_if_expired)
- [Session Management](#session-management)
  - [Session Configuration](#session-configuration)
  - [The Session Object](#the-session-object)
  - [get_session Dependency](#get_session-dependency)
  - [Session Access Patterns](#session-access-patterns)
  - [Session API](#session-api)
    - [session.get()](#sessionget)
    - [session.to_dict()](#sessionto_dict)
    - [session.from_callback()](#sessionfrom_callback)
    - [session.save()](#sessionsave)
    - [session.clear()](#sessionclear)
    - [session.get_session_response()](#sessionget_session_response)
    - [session.get_token_response()](#sessionget_token_response)
  - [CSRF Protection](#csrf-protection)
- [Auth Dependencies](#auth-dependencies)
  - [Session-Based Authentication](#session-based-authentication)
    - [require_session_auth](#require_session_auth-create_session_auth_dependency)
  - [JWT Bearer Token Authentication](#jwt-bearer-token-authentication)
    - [require_jwt_auth](#require_jwt_auth-create_jwt_auth_dependency)
  - [Multi-Strategy Authentication](#multi-strategy-authentication)
    - [require_auth](#require_auth-create_auth_dependency)
  - [Auth Dependency Error Handling](#auth-dependency-error-handling)
- [Debug Logging](#debug-logging)
- [Related Wristband SDKs](#related-wristband-sdks)
- [Demo Application](#wristband-multi-tenant-fastapi-demo-app)
- [Questions](#questions)

<br>

---

<br>

## Migrating From Older SDK Versions

On an older version of our SDK? Check out our migration guide:

- [Instructions for migrating to Version 3.x (latest)](migration/v3/README.md)
- [Instructions for migrating to Version 2.x](migration/v2/README.md)
- [Instructions for migrating to Version 1.x](migration/v1/README.md)

<br>

## Prerequisites

> **⚡ Try Our FastAPI Quickstart!**
>
> For the fastest way to get started with FastAPI authentication, follow our [Quick Start Guide](https://docs.wristband.dev/docs/auth-quick-start). It walks you through setting up a working FastAPI app with Wristband authentication in minutes. Refer back to this README for comprehensive documentation and advanced usage patterns.

Before installing, ensure you have:

- [Python](https://www.python.org/) >= 3.11
- [FastAPI](https://fastapi.tiangolo.com/) >= 0.100.0
- Your preferred package manager (pip, poetry, uv, etc.)

<br/>

## Installation

Install the `wristband-fastapi-auth` package from PyPI.

```bash
# With pip
pip install wristband-fastapi-auth

# Or if using poetry
poetry add wristband-fastapi-auth

# Or if using pipenv
pipenv install wristband-fastapi-auth
```

<br>

## Usage

### 1) Initialize the Auth SDK

Create an instance of the SDK to use across your project. This centralizes all authentication configuration and provides the core SDK instance across your FastAPI application.

Create a `WristbandAuth` instance in a central location (e.g., `src/auth/wristband.py`):

```python
# src/auth/wristband.py
from wristband.fastapi_auth import AuthConfig, WristbandAuth

# Configure Wristband authentication
auth_config = AuthConfig(
    client_id="<your_client_id>",
    client_secret="<your_client_secret>",
    wristband_application_vanity_domain="<your_wristband_app_vanity_domain>",
)

# Initialize Wristband auth instance
wristband_auth = WristbandAuth(auth_config)
```

> **💡 Disabling Secure Cookies in Local Development**
>
> By default, `WristbandAuth` creates secure cookies (for tracking login state), meaning they are only sent over HTTPS connections. Most browsers make an exception for localhost and allow secure cookies to be sent over HTTP (e.g., http://localhost). However, some browsers, such as Safari, enforce stricter rules and never send secure cookies over HTTP, even for localhost. If you need to disable the secure cookies for local development, set `dangerously_disable_secure_cookies=True`. However, be sure to **re-enable secure cookies before deploying to production**.

<br>

### 2) Set Up Session Management

This SDK is unopinionated about session management after authentication. For convenience, we provide encrypted cookie-based sessions: a lightweight approach that requires no backend infrastructure like Redis or databases.

Add the SDK's `SessionMiddleware` to your FastAPI application:

```python
# src/main.py
import uvicorn
from fastapi import FastAPI
from wristband.fastapi_auth import SessionMiddleware


def create_app() -> FastAPI:
    app = FastAPI()

    # Add session middleware.
    # IMPORTANT: Use a strong 32+ character secret in production.
    # To generate a secret, visit https://securepassword.dev/?type=secret_key
    app.add_middleware(SessionMiddleware, secret_key="<your-secret>")

    return app

# Uvicorn
app = create_app()
if __name__ == '__main__':
    uvicorn.run("main:app", host="localhost", port=6001, reload=True)
```

Once configured, the middleware automatically attaches a session object to every request at `request.state.session`. You can read and write session data using dictionary-style access (`request.state.session["key"]`), attribute access (`request.state.session.key`), or helper methods like `get()`, `save()`, and `clear()`. All session modifications are automatically encrypted and persisted to cookies after your route handler completes.

> **💡 Server-side Sessions**
>
> For applications requiring server-side session storage, consider other libraries, such as [starsessions](https://github.com/alex-oleshkevich/starsessions), which supports Redis and other backends.

<br>

### 3) Add Auth Endpoints

There are **four core API endpoints** your FastAPI server should expose to facilitate authentication workflows in Wristband:

- Login Endpoint
- Callback Endpoint
- Logout Endpoint
- Session Endpoint

You'll need to add these endpoints to your FastAPI routes. There's also one additional endpoint you can implement depending on your authentication needs:

- Token Endpoint (optional)

<br>

#### Register Auth Endpoints

First, create a dedicated file for your authentication endpoints (e.g., `src/routes/auth_routes.py`). This keeps your auth logic organized and separate from your application routes.

```python
# src/routes/auth_routes.py
from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from wristband.fastapi_auth import (
  get_session,
  LogoutConfig,
  RedirectRequiredCallbackResult,
  Session,
  SessionResponse,
  TokenResponse
)
from auth.wristband import require_session_auth, wristband_auth

router = APIRouter()

# ...Auth Endpoints will go here...
```

Then, include your auth routes in your FastAPI application:

```python
# src/main.py
import uvicorn
from fastapi import FastAPI
from routes.auth_routes import router as auth_router # <-- ADD
from wristband.fastapi_auth import SessionMiddleware


def create_app() -> FastAPI:
    app = FastAPI()

    app.add_middleware(SessionMiddleware, secret_key="<your-secret>")

    # ADD: include auth routes - path prefix can be whatever you prefer.
    app.include_router(auth_router, prefix="/api/auth")

    return app

app = create_app()
if __name__ == '__main__':
    uvicorn.run("main:app", host="localhost", port=6001, reload=True)
```

From here, you'll implement the auth endpoints in this auth routes file.

<br>

#### Login Endpoint

The goal of the Login Endpoint is to initiate an auth request by redirecting to the [Wristband Authorization Endpoint](https://docs.wristband.dev/reference/authorizev1). It will store any state tied to the auth request in a Login State Cookie, which will later be used by the Callback Endpoint. The frontend of your application should redirect to this endpoint when users need to log in to your application.

```python
# src/routes/auth_routes.py (continued)

# ...

# Login Endpoint - Route path can be whatever you prefer
@router.get('/login')
async def login(request: Request) -> Response:
    # Construct the authorize request URL and redirect to the Wristband Authorize Endpoint
    return await wristband_auth.login(request)

# ...
```

<br>

#### Callback Endpoint

The goal of the Callback Endpoint is to receive incoming calls from Wristband after the user has authenticated and ensure that the Login State cookie contains all auth request state in order to complete the Login Workflow. From there, it will call the [Wristband Token Endpoint](https://docs.wristband.dev/reference/tokenv1) to fetch necessary JWTs, call the [Wristband Userinfo Endpoint](https://docs.wristband.dev/reference/userinfov1) to get the user's data, and create a session for the application containing the JWTs and user data.

**Make sure to inject the `get_session` dependency to get access to the user's session!**

```python
# src/routes/auth_routes.py (continued)

# ...

# Callback Endpoint - Route path can be whatever you prefer
@router.get('/callback')
async def callback(request: Request, session: Session = Depends(get_session)) -> Response:
    # NOTE: PASS A FUNCTION THAT RETURNS THE REDIRECT LOCATION FOR THE RETURNED RESPONSE
    callback_result = await wristband_auth.callback(
        request,
        # Return the URL to send the user to after successful login
        lambda req, data: data.return_url or "<your_app_home_url>",
    )

    # Certain edge cases may require you to redirect back to the Login Endpoint
    if isinstance(callback_result, RedirectRequiredCallbackResult):
        print(callback_result.reason)  # <- Optional debugging info
        return callback_result.response

    # Save authentication data in the session
    session.from_callback(callback_result.callback_data)

    # Send the user back to your application
    return callback_result.response

# ...
```

<br>

#### Logout Endpoint

The goal of the Logout Endpoint is to destroy the application's session that was established during the Callback Endpoint execution. If refresh tokens were requested during the Login Workflow, then a call to the [Wristband Revoke Token Endpoint](https://docs.wristband.dev/reference/revokev1) will occur. It then will redirect to the [Wristband Logout Endpoint](https://docs.wristband.dev/reference/logoutv1) in order to destroy the user's authentication session within the Wristband platform. From there, Wristband will send the user to the Tenant-Level Login Page (unless configured otherwise).

**Make sure to inject the `get_session` dependency to get access to the user's session!**

```python
# src/routes/auth_routes.py (continued)

# ...

# Logout Endpoint - Route path can be whatever you prefer
@router.get('/logout')
async def logout(request: Request, session: Session = Depends(get_session)) -> Response:
    # Get all the necessary session data needed to perform the logout operation.
    logout_config = LogoutConfig(
        refresh_token=session.refresh_token,
        tenant_custom_domain=session.tenant_custom_domain,
        tenant_name=session.tenant_name,
    )

    # Clear the user's session in FastAPI.
    session.clear()

    # Return the redirect response that sends the user to the Wristband Logout Endpoint.
    return await wristband_auth.logout(request, logout_config)

# ...
```

<br>

#### Session Endpoint

> [!NOTE]
> This endpoint is required for Wristband frontend SDKs to function. For more details, see the [Wristband Session Management documentation](https://docs.wristband.dev/docs/session-management-backend-server).

Wristband frontend SDKs require a Session Endpoint in your backend to verify authentication status and retrieve session metadata. Create a protected session endpoint that uses `session.get_session_response()` to return the session response format expected by Wristband's frontend SDKs. The response model will always have a `user_id` and a `tenant_id` in it. You can include any additional data for your frontend by customizing the `metadata` parameter (optional), which requires JSON-serializable values.

**The response must not be cached**. When this endpoint is protected with the `require_session_auth` dependency, the dependency saves the session on every request (rolling sessions), and the SDK automatically sets `Cache-Control: no-store` and `Pragma: no-cache` headers on any response that writes session cookies.

> **⚠️ Important:**
> Make sure to protect this endpoint by injecting the `require_session_auth` dependency you created!

```python
# src/routes/auth_routes.py (continued)

# ...

# Session Endpoint - Route path can be whatever you prefer
@router.get("/session")
async def get_session_response(session: Session = Depends(require_session_auth)) -> SessionResponse:
    return session.get_session_response(metadata={ "foo": "bar" })
```

The Session Endpoint returns a `SessionResponse` model to your frontend:

```json
{
  "tenantId": "tenant_abc123",
  "userId": "user_xyz789",
  "metadata": {
    "foo": "bar",
    // Any other optional data you provide...
  }
}
```

<br>

#### Token Endpoint (Optional)

> [!NOTE]
> This endpoint is required when your frontend needs to make authenticated API requests directly to Wristband or other protected services. For more details, see the [Wristband documentation on using access tokens from the frontend](https://docs.wristband.dev/docs/authenticating-api-requests-with-bearer-tokens#using-access-tokens-from-the-frontend).
>
> If your application doesn't need frontend access to tokens (e.g., all API calls go through your backend), you can skip this endpoint.

Some applications require the frontend to make direct API calls to Wristband or other protected services using the user's access token. The Token Endpoint provides a secure way for your frontend to retrieve the current access token and its expiration time without exposing it in the session cookie or in browser storage. Create a protected token endpoint that uses `session.get_token_response()` to return the token data expected by Wristband's frontend SDKs.

**The response must not be cached**. When this endpoint is protected with the `require_session_auth` dependency, the dependency saves the session on every request (rolling sessions), and the SDK automatically sets `Cache-Control: no-store` and `Pragma: no-cache` headers on any response that writes session cookies.

> **⚠️ Important:**
> Make sure to protect this endpoint by injecting the `require_session_auth` dependency you created!

```python
# src/routes/auth_routes.py (continued)

# ...

# Token Endpoint - Route path can be whatever you prefer
@router.get("/token")
async def get_token_response(session: Session = Depends(require_session_auth)) -> TokenResponse:
    return session.get_token_response()
```

The Token Endpoint returns a `TokenResponse` model to your frontend:

```json
{
  "accessToken": "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9...",
  "expiresAt": 1735689600000
}
```

Your frontend can then use the `accessToken` in the Authorization header when making API requests:

```typescript
const tokenResponse = await fetch('/api/auth/token');
const { accessToken } = await tokenResponse.json();

// Use token to call Wristband API
const userResponse = await fetch('https://<your-wristband-app-vanity_domain>/api/v1/users/123', {
  headers: {
    'Authorization': `Bearer ${accessToken}`
  }
});
```

<br>

### 4) Protect Your API Routes

Once your auth endpoints are set up, you can use dependency injection to protect routes that require authentication. Much like the Session Endpoint (or Token Endpoint), you can apply the `require_session_auth` dependency to any route that needs authentication.

> **💡 Multiple Auth Strategies Available**
>
> This SDK also supports JWT bearer tokens and multi-strategy authentication. For the full range of authentication options, see the [Auth Dependencies](#auth-dependencies) section.

#### Set Up Authentication Dependency

First, configure the auth dependency in your Wristband configuration file. At minimum, you'll need one for protecting your Session Endpoint (and optionally your Token Endpoint if you created it).

```python
# src/auth/wristband.py (continued)

# ...

# Creates a dependency that validates sessions, handles CSRF protection (if enabled),
# and automatically refreshes expired tokens.
require_session_auth = wristband_auth.create_session_auth_dependency()

# Export for use across your application
__all__ = ["wristband_auth", "require_session_auth"]
```

Then apply the dependency to your protected routes:

```python
# Example Usage
from fastapi import APIRouter, Depends
from wristband.fastapi_auth import Session
from auth.wristband import require_session_auth

router = APIRouter()

# Router-level protection
protected_router = APIRouter(dependencies=[Depends(require_session_auth)])

# ...or...

# Endpoint-level protection with implicit session access via request.state
@router.get("/protected", dependencies=[Depends(require_session_auth)])
async def protected_endpoint(request: Request):
    return {"message": f"Hello, {request.state.session.user_id}"}

# ...or...

# Endpoint-level protection with explicit, typed Session injection
@router.get("/protected")
async def protected_endpoint(session: Session = Depends(require_session_auth)):
    return {"message": f"Hello, {session.user_id}"}
```

The authentication dependency automatically:

- ✅ Validates authentication - Checks session validity
- ✅ Refreshes expired tokens - When `refresh_token` and `expires_at` are present in session (with up to 3 retry attempts)
- ✅ Extends session expiration - Rolling session window on each authenticated request
- ✅ Prevents caching - Sets `Cache-Control: no-store` and `Pragma: no-cache` on the response whenever the session is saved
- ✅ Validates CSRF tokens - Checks CSRF tokens to prevent [cross-site request forgery](https://docs.wristband.dev/docs/csrf-protection-for-backend-servers) attacks (only if enabled in your session config)
- ✅ Returns 401 for unauthenticated requests - Automatically rejects invalid or missing sessions

<br>

### 5) Use Your Access Token with APIs

> [!NOTE]
> This section is only applicable if you need to call Wristband APIs or protect your own backend services with Wristband tokens.

If you intend to utilize Wristband APIs within your application or secure any backend APIs or downstream services using the access token provided by Wristband, you must include this token in the `Authorization` HTTP request header.

```bash
Authorization: Bearer <access_token_value>
```

The access token is available in different ways depending on your authentication strategy.

#### Session-Based Authentication

When using session-based authentication, the access token is stored in the session and accessible via the `Session` dependency:

```python
# src/routes/example_routes.py
import httpx2
from fastapi import APIRouter, Depends, HTTPException, status
from wristband.fastapi_auth import Session
from auth.wristband import require_session_auth

router = APIRouter()

@router.post("/orders")
async def create_order(
    order_data: dict,
    session: Session = Depends(require_session_auth)
):
    try:
        db.save(order_data)
        
        # Pass your access token to downstream API
        async with httpx2.AsyncClient() as client:
            await client.post(
                "https://api.example.com/email-receipt",
                json=order_data,
                headers={
                    "Authorization": f"Bearer {session.access_token}"
                }
            )
        
        return {"status": "created"}
    except Exception as e:
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR)
```

#### JWT Bearer Token Authentication

When using JWT authentication, both the raw JWT string as well as the decoded JWT payload are available in the `JWTAuthResult` dependency.

> **💡 JWT Authentication**
>
> For more on JWT authentication, see the [Auth Dependencies](#auth-dependencies) section.

```python
# src/routes/example_routes.py
import httpx2
from fastapi import APIRouter, Depends, HTTPException, status
from wristband.fastapi_auth import JWTAuthResult
from auth.wristband import require_jwt_auth

router = APIRouter()

@router.post("/orders")
async def create_order(
    order_data: dict,
    auth: JWTAuthResult = Depends(require_jwt_auth)
):
    try:
        db.save(order_data)
        
        # Pass your access token to downstream API
        async with httpx2.AsyncClient() as client:
            await client.post(
                "https://api.example.com/email-receipt",
                json=order_data,
                headers={
                    "Authorization": f"Bearer {auth.jwt}"
                }
            )
        
        return {"status": "created"}
    except Exception as e:
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR)
```

#### Using Access Tokens from the Frontend

For scenarios where your frontend needs to make direct API calls with the user's access token, use the [Token Endpoint](#token-endpoint-optional) to securely retrieve the current access token.

<br>

## Auth Configuration Options

The `WristbandAuth()` constructor is used to instantiate the Wristband SDK. It takes an `AuthConfig` type as an argument.

```python
def __init__(self, auth_config: AuthConfig) -> None:
```

| AuthConfig Field | Type | Required | Auto-Configurable | Description |
| ---------------- | ---- | -------- | ----------------- | ----------- |
| application_authorization_requests_enabled | Optional[bool] | No | Yes | Flag indicating whether application-level authorization requests are enabled. Defaults to `True`. This setting applies when a user lands on your Login Endpoint with an Application-Level domain that has no tenant information (e.g. `https://yourapp.io/auth/login`), and the SDK is unable to resolve that into a Tenant-Level domain. When `True`, `login()` redirects to a Wristband Authorize Endpoint URL using the Application-Level domain. This starts the authorization code flow and creates a Login State Cookie, and Wristband completes tenant discovery as part of that flow. When `False`, `login()` redirects to the Application-Level Login (Tenant Discovery) Page URL, and no authorization request is started yet. See [Application-Level Authorization Requests](#application-level-authorization-requests). |
| auto_configure_enabled | bool | No | _N/A_ | Flag that tells the SDK to automatically set some of the SDK configuration values by calling to Wristband's SDK Auto-Configuration Endpoint. Any manually provided configurations will take precedence over the configs returned from the endpoint. Auto-configure is enabled by default. When disabled, if manual configurations are not provided, then an error will be thrown. |
| client_id | str | Yes | No | The ID of the Wristband client. |
| client_secret | str | Yes | No | The client's secret. |
| custom_application_login_page_url | Optional[str] | No | Yes | Custom Application-Level Login Page URL (i.e. Tenant Discovery Page URL), for when you self-host that page. Only used when `application_authorization_requests_enabled` is `False`. In that case, whenever `login()` or `logout()` cannot resolve a Tenant-Level domain, the SDK redirects to this URL instead of your Wristband-hosted Application-Level Login Page URL. |
| dangerously_disable_secure_cookies | bool | No | No | **USE WITH CAUTION:** If set to `True`, the "Secure" attribute will not be included in any cookie settings. This should only be done when testing in local development environments that don't have HTTPS enabled.  If not provided, this value defaults to `False`. |
| is_application_custom_domain_active | Optional[bool] | No | Yes | Indicates whether your Wristband application is configured with an Application-Level custom domain that is active. Defaults to `False`. This tells the SDK which URL format to use when constructing the Wristband Authorize Endpoint URL. This has no effect on any tenant custom domains passed to your Login Endpoint either via the `tenant_custom_domain` query parameter or via the `default_tenant_custom_domain` config. |
| login_state_secret | Optional[str] | No | No | A 32 character (or longer) secret used for encryption and decryption of login state cookies. If not provided, it will default to using the client secret. For enhanced security, it is recommended to provide a value that is unique from the client secret. You can generate a secure secret key at [https://securepassword.dev](https://securepassword.dev/?type=secret_key). |
| login_url | Optional[str] | Only when `auto_configure_enabled` is set to `False` | Yes | The URL of your application's login endpoint.  This is the endpoint within your application that redirects to Wristband to initialize the login flow. If you intend to use tenant subdomains in your Login Endpoint URL, then this value must contain the `{tenant_name}` placeholder exactly once, as the leftmost part of the hostname. For example: `https://{tenant_name}.yourapp.com/auth/login`. The SDK uses this value to determine your application's root domain for parsing tenant subdomains (e.g. `yourapp.com`), and to determine a non-tenant-specific Login Endpoint URL by removing the `{tenant_name}` subdomain (e.g. `https://yourapp.com/auth/login`). |
| redirect_uri | Optional[str] | Only when `auto_configure_enabled` is set to `False` | Yes | The URI that Wristband will redirect to after authenticating a user.  This should point to your application's callback endpoint. If you intend to use tenant subdomains in your Callback Endpoint URL, then this value must contain the `{tenant_name}` placeholder exactly once, as the leftmost part of the hostname. For example: `https://{tenant_name}.yourapp.com/auth/callback`. The `redirect_uri` must contain the `{tenant_name}` placeholder if the `login_url` contains it, and must not contain it otherwise. |
| scopes | List[str] | No | No | The scopes required for authentication. Refer to the [UserInfo API docs](https://docs.wristband.dev/reference/userinfov1) for currently supported scopes. The default value is `["openid", "offline_access", "email"]`. |
| token_expiration_buffer | int | No | No | Buffer time (in seconds) to subtract from the access token’s expiration time. This causes the token to be treated as expired before its actual expiration, helping to avoid token expiration during API calls. Defaults to 60 seconds. |
| trust_proxy_headers | bool | No | No | Flag indicating whether to trust the `X-Forwarded-Host` header when determining the host of an incoming request. Defaults to `False`. When `False`, the host is read from the `Host` header only. When `True`, the first value of the `X-Forwarded-Host` header is used, falling back to the `Host` header. The host is used to resolve tenant subdomains and to validate return URLs. Only enable this when your application runs behind a reverse proxy that sets or overwrites the `X-Forwarded-Host` header. The request protocol (HTTP or HTTPS) always comes from the request URL, so when TLS terminates at your proxy, configure your ASGI server to trust the proxy's forwarded protocol (e.g. Uvicorn's `--forwarded-allow-ips`). |
| wristband_application_vanity_domain | str | Yes | No | The vanity domain of the Wristband application. |

<br>

### WristbandAuth()

```python
wristband_auth = WristbandAuth(auth_config: AuthConfig)
```

This constructor creates an instance of `WristbandAuth` using lazy auto-configuration. Auto-configuration is enabled by default and will fetch any missing configuration values from the Wristband SDK Configuration Endpoint when any auth function is first called (i.e. `login`, `callback`, etc.). Set `auto_configure_enabled` to `False` to prevent the SDK from making an API request to the Wristband SDK Configuration Endpoint. In the event auto-configuration is disabled, you must manually configure all required values. Manual configuration values take precedence over auto-configured values.

| Method | When Config is Fetched | Use When |
| ------ | ---------------------- | -------- |
| WristbandAuth() (default) | Lazily, on first auth method call (login, callback, etc.) | Standard usage - allows your app to start without waiting for config |
| WristbandAuth.discover() | Eagerly, immediately when called | You want to fail fast at startup if auto-config is unavailable |

**Minimal config with auto-configure (default behavior)**
```python
wristband_auth: WristbandAuth = WristbandAuth(AuthConfig(
    client_id="your-client-id",
    client_secret="your-client-secret",
    wristband_application_vanity_domain="auth.yourapp.io"
))
```

**Manual override with partial auto-configure for some fields**
```python
wristband_auth: WristbandAuth = WristbandAuth(AuthConfig(
    client_id="your-client-id",
    client_secret="your-client-secret",
    wristband_application_vanity_domain="auth.yourapp.io",
    login_url="https://yourapp.io/auth/login",  # Manually override "login_url"
    # "redirect_uri" will be auto-configured
))
```

**Auto-configure disabled**
```python
wristband_auth: WristbandAuth = WristbandAuth(AuthConfig(
    auto_configure_enabled=False,
    client_id="your-client-id",
    client_secret="your-client-secret",
    wristband_application_vanity_domain="auth.custom.com",
    # Must manually configure non-auto-configurable fields
    application_authorization_requests_enabled=True,
    is_application_custom_domain_active=True,
    login_url="https://{tenant_name}.custom.com/auth/login",
    redirect_uri="https://{tenant_name}.custom.com/auth/callback",
))
```

<br>

### WristbandAuth.discover()

This method performs eager auto-configuration on an existing `WristbandAuth` instance. Unlike the default lazy auto-configuration behavior, this method immediately fetches and resolves all auto-configuration values from the Wristband SDK Configuration Endpoint during the call. This is useful when you want to fail fast if auto-configuration is unavailable, or when you need configuration values resolved before making any auth method calls. Manual configuration values take precedence over auto-configured values.

> [!WARNING]
> NOTE: This method can only be called when `auto_configure_enabled` is `True`. If auto-configuration is disabled, a `WristbandError` will be raised.

**Eager auto-configure with error handling**
```python
try:
    wristband_auth: WristbandAuth = WristbandAuth(AuthConfig(
        client_id="your-client-id",
        client_secret="your-client-secret",
        wristband_application_vanity_domain="auth.yourapp.io"
    ))
    
    await wristband_auth.discover()
    
    #
    # ...Configuration is now resolved and validated...
    #
except WristbandError as error:
    print(f'Auto-configuration failed: {error.error_description}')
```

<br>

## Auth API

### login()

```python
async def login(self, request: Request, config: LoginConfig = LoginConfig()) -> Response:
```

| Parameter | Type | Required | Description |
| --------- | ---- | -------- | ----------- |
| request | Request | Yes | The FastAPI request object. |
| config | LoginConfig | No | Optional configuration if your application needs custom behavior. |

The `login()` method starts the login flow. It determines which domain to use for the Wristband Authorize Endpoint, creates a Login State Cookie, and returns a redirect response that your Login Endpoint should return to send the user there.

```python
response: Response = await wristband_auth.login(request)
```

The domain depends on what tenant information is in the request. The tenant can be identified by a tenant custom domain (`tenant_custom_domain` query parameter), a tenant subdomain, or a tenant name (`tenant_name` query parameter). If no tenant can be identified, the SDK falls back to an Application-Level flow. See [Which Domains Are Used in the Authorize URL?](#which-domains-are-used-in-the-authorize-url) and [Application-Level Authorization Requests](#application-level-authorization-requests) below for the full details.

The `login()` method can also take optional configuration if your application needs custom behavior:

| LoginConfig Field | Type | Required | Description |
| ----------------- | ---- | -------- | ----------- |
| custom_state | Optional[dict[str, Any]] | No | Additional state to save in the Login State Cookie during login. When the callback completes successfully, `callback()` returns this custom state unmodified as `custom_state` in the callback data. This is useful for carrying application-specific context through the login redirect, such as which flow or action started the login. |
| default_tenant_name | Optional[str] | No | An optional default tenant name to use for the login request in the event the tenant name cannot be found in either the subdomain or query parameters (depending on your subdomain configuration). Useful when most or all users of your application belong to the same tenant, so they skip tenant discovery. Because it always resolves a tenant, Application-Level authorization requests and the Tenant Discovery Page are never used when it is set. |
| default_tenant_custom_domain | Optional[str] | No | An optional default tenant custom domain to use for the login request in the event the tenant custom domain cannot be found in the query parameters. Useful when most or all users of your application log in through the same tenant custom domain, so they skip tenant discovery. Because it always resolves a tenant, Application-Level authorization requests and the Tenant Discovery Page are never used when it is set. |
| return_url | Optional[str] | No | A URL to send the user to after authentication is completed. This is useful for returning users to the page they were trying to reach before being asked to log in, so they land back where they started instead of on a default page. It is stored in the Login State Cookie and returned as `return_url` in the callback data, where your Callback Endpoint can redirect to it. If provided, it takes precedence over the `return_url` query parameter. The value is validated during the callback: relative URLs are resolved against the callback request, and URLs that do not match your application's domain are dropped. See [Return URLs](#return-urls) for more details. |

#### Which Domains Are Used in the Authorize URL?

The SDK automatically determines the appropriate domain configuration when constructing the Wristband Authorize URL, which your login endpoint will redirect users to during the login flow. The selection follows this precedence order, where the first five options all resolve to a Tenant-Level domain:

1. `tenant_custom_domain` query parameter: If provided, this takes top priority.
2. Tenant subdomain in the URL: Used if your `login_url` contains the `{tenant_name}` placeholder and there is a subdomain present in the host.
3. `tenant_name` query parameter: Evaluated if no tenant subdomain is found in the host.
4. `default_tenant_custom_domain` in LoginConfig: Used if none of the above are present.
5. `default_tenant_name` in LoginConfig: Used as the final fallback.

Tenant names (from the subdomain, the `tenant_name` query parameter, or `default_tenant_name`) must be a single DNS label: letters, digits, and inner hyphens, up to 63 characters. Tenant custom domains must be a valid hostname with no port, path, or credentials. Any value that doesn't match is ignored, as if it wasn't passed, so a crafted link like `/auth/login?tenant_name=evil.com%23` can't send users off Wristband. A `tenant_custom_domain` query parameter that passes this check is also verified with Wristband before it's used.

If none of these resolve a Tenant-Level domain, what happens next depends on your `application_authorization_requests_enabled` configuration:

- **Enabled (the Wristband Dashboard default):** The SDK redirects to a Wristband Authorize Endpoint URL using your application's vanity domain, letting Wristband handle tenant discovery as part of the same authorization flow. See [Application-Level Authorization Requests](#application-level-authorization-requests) below.
- **Disabled:** Instead of the Wristband Authorize Endpoint, the SDK redirects to the appropriate Application-Level Login (Tenant Discovery) Page URL. This is either the Wristband-hosted page (the default), or the `custom_application_login_page_url` if you configured a URL for self-hosting that page.

> [!NOTE]
> The `tenant_custom_domain` query parameter (#1) is validated against the Wristband Tenant Custom Domain Validation API. If the value is not a valid tenant custom domain for your application, it is ignored and skipped over during evaluation, and the SDK continues on to the next entry in the precedence order above.

#### Application-Level Authorization Requests

Wristband accepts OIDC authorization requests through tenant vanity domains (e.g. `https://tenantA-yourapp-yourcompany.us.wristband.dev/api/v1/oauth2/authorize`) and, when Application-Level Authorization Requests are enabled, through your application's vanity domain as well (e.g. `https://yourapp-yourcompany.us.wristband.dev/api/v1/oauth2/authorize`). This gives your application one fixed, static Authorization Endpoint URL, which some third-party platforms and SDKs (e.g. Supabase) require because they can't accommodate dynamic, per-tenant URLs.

This is enabled by default on your Application in the Wristband Dashboard, and the SDK picks up that setting through auto-configuration of the `application_authorization_requests_enabled` config. In the SDK, it only changes behavior in the one case where `login()` cannot resolve a Tenant-Level domain from the request, such as when a user lands on your Login Endpoint at your application's domain without any tenant information. Instead of redirecting to the Application-Level Login (Tenant Discovery) Page URL, `login()` redirects to a Wristband Authorize Endpoint URL that uses your application's vanity domain, and Wristband handles tenant discovery as part of that same authorization flow.

To disable this behavior, set `application_authorization_requests_enabled` to `False`. When a Tenant-Level domain cannot be resolved, `login()` will then redirect to the Application-Level Login (Tenant Discovery) Page URL instead, where the user identifies their tenant before being sent back to your Login Endpoint to start a Tenant-Level authorization request.

**Without tenant subdomains**

If your application doesn't use tenant subdomains (i.e., your `login_url` does not contain the `{tenant_name}` placeholder), no additional configuration is needed beyond `application_authorization_requests_enabled` being `True`. It is set explicitly below for clarity:

```python
wristband_auth = WristbandAuth(
    AuthConfig(
        wristband_application_vanity_domain="yourapp-yourcompany.us.wristband.dev",
        client_id="ic6saso5hzdvbnof3bwgccejxy",
        client_secret="30e9977124b13037d035be10d727806f",
        login_url="https://yourapp.io/auth/login",
        redirect_uri="https://yourapp.io/auth/callback",
        application_authorization_requests_enabled=True,
    )
)
```

**With tenant subdomains**

If your application uses tenant subdomains (i.e., your `login_url` contains the `{tenant_name}` placeholder), no additional configuration is needed either. When the SDK needs a non-tenant-specific Login Endpoint URL (see [logout()](#logout) for when this happens), it removes the `{tenant_name}` subdomain from your `login_url`. For example, `https://{tenant_name}.yourapp.io/auth/login` becomes `https://yourapp.io/auth/login`:

```python
wristband_auth = WristbandAuth(
    AuthConfig(
        wristband_application_vanity_domain="yourapp-yourcompany.us.wristband.dev",
        client_id="ic6saso5hzdvbnof3bwgccejxy",
        client_secret="30e9977124b13037d035be10d727806f",
        login_url="https://{tenant_name}.yourapp.io/auth/login",
        redirect_uri="https://{tenant_name}.yourapp.io/auth/callback",
        application_authorization_requests_enabled=True,
    )
)
```

In this configuration, the Login State Cookie is scoped to your root domain (e.g. `Domain=.yourapp.io`). The Application-Level login starts on your root domain, but Wristband redirects back to the tenant's Callback Endpoint (e.g. `https://tenantA.yourapp.io/auth/callback`) after tenant discovery, so the cookie must be readable on every tenant subdomain.

When a tenant can be resolved, such as when a user navigates directly to a Tenant-Level Login URL (e.g. a bookmarked link), `login()` always proceeds with the standard Tenant-Level flow. This is especially relevant for [Global and Standalone tenants](https://docs.wristband.dev/docs/tenants-1), which are either excluded from tenant discovery results entirely (Global Tenants) or intended to bypass Application-Level branding altogether (Standalone Tenants). Users of these tenant types should always reach your Login Endpoint with their tenant already resolvable, so this setting has no bearing on their experience.

#### Tenant Name Query Param

If your application does not use tenant subdomains, you can pass the `tenant_name` query parameter to your Login Endpoint, and `login()` will redirect to the appropriate Wristband Authorize Endpoint URL for that tenant.

```sh
GET https://yourapp.io/auth/login?tenant_name=customer01
```

Your AuthConfig would look like the following when creating an SDK instance without any subdomains:

```python
auth_config = AuthConfig(
   client_id="ic6saso5hzdvbnof3bwgccejxy",
   client_secret="30e9977124b13037d035be10d727806f",
   login_state_secret="7ffdbecc-ab7d-4134-9307-2dfcc52f7475",
   login_url="https://yourapp.io/auth/login",
   redirect_uri="https://yourapp.io/auth/callback",
   wristband_application_vanity_domain="yourapp-yourcompany.us.wristband.dev",
)
```

#### Tenant Subdomains

If your application uses tenant subdomains, you do not need to pass a query parameter to your FastAPI Login Endpoint. `login()` parses the tenant subdomain from the host and redirects to the appropriate Wristband Authorize Endpoint URL for that tenant. To parse the subdomain correctly, the SDK determines your application's root domain from your `login_url` by removing the `{tenant_name}` subdomain (e.g. `https://{tenant_name}.yourapp.io/auth/login` gives a root domain of `yourapp.io`).

```sh
GET https://customer01.yourapp.io/auth/login
```

Your AuthConfig would look like the following when creating an SDK instance when using subdomains:

```python
auth_config = AuthConfig(
    client_id="ic6saso5hzdvbnof3bwgccejxy",
    client_secret="30e9977124b13037d035be10d727806f",
    login_state_secret="7ffdbecc-ab7d-4134-9307-2dfcc52f7475",
    login_url="https://{tenant_name}.yourapp.io/auth/login",
    redirect_uri="https://{tenant_name}.yourapp.io/auth/callback",
    wristband_application_vanity_domain="yourapp-yourcompany.us.wristband.dev",
)
```

#### Default Tenant Name

For certain use cases, it may be useful to specify a default tenant name in the event that the `login()` method cannot find a tenant name in either the query parameters or in the URL subdomain. You can specify a fallback default tenant name via a `LoginConfig` object:

```python
response: Response = await wristband_auth.login(
    request=request, 
    config=LoginConfig(default_tenant_name="default")
)
```

#### Tenant Custom Domain Query Param

If your application uses tenant custom domains, you can pass the `tenant_custom_domain` query parameter to your Login Endpoint, and `login()` will redirect to the appropriate Wristband Authorize Endpoint URL using that tenant custom domain.

```sh
GET https://yourapp.io/auth/login?tenant_custom_domain=mytenant.com
```

The tenant custom domain takes precedence over all other possible domains when present.

#### Default Tenant Custom Domain

For certain use cases, it may be useful to specify a default tenant custom domain in the event that the `login()` method cannot find a tenant custom domain in the query parameters. You can specify a fallback default tenant custom domain via a `LoginConfig` object:

```python
response: Response = await wristband_auth.login(
    request=request, 
    config=LoginConfig(default_tenant_custom_domain="mytenant.com")
)
```

The default tenant custom domain takes precedence over all other possible domain configurations when present except for the case where the `tenant_custom_domain` query parameter exists in the request.

#### Custom State

Before your Login Endpoint redirects to Wristband, it will create a Login State Cookie to cache all necessary data required in the Callback Endpoint to complete any auth requests. You can inject additional state into that cookie via a `LoginConfig` object:

```python
response: Response = await wristband_auth.login(
    request=request, 
    config=LoginConfig(custom_state={"test": "abc"})
)
```

> [!WARNING]
> Injecting custom state is an advanced feature, and it is recommended to use `custom_state` sparingly. Most applications may not need it at all. The max cookie size is 4kB. From our own tests, passing a `custom_state` JSON of at most 1kB should be a safe ceiling.

#### Login Hints

Wristband will redirect to your FastAPI Login Endpoint for workflows like Application-Level Login (Tenant Discovery) and can pass the `login_hint` query parameter as part of the redirect request:

```sh
GET https://customer01.yourapp.io/auth/login?login_hint=user@wristband.dev
```

If Wristband passes this parameter, it will be appended as part of the redirect request to the Wristband Authorize Endpoint. Typically, the email form field on the Tenant-Level Login page is pre-filled when a user has previously entered their email on the Application-Level Login Page.

#### IDP Hints

If you want to bypass the Wristband-hosted Tenant Login Page entirely and send users directly to a specific identity provider's login page, you can pass the `idp_hint` query parameter to your Login Endpoint:

```sh
GET https://customer01.yourapp.io/auth/login?idp_hint=google
```

The value should be the `name` field of an identity provider that is currently enabled for the tenant. When Wristband receives this hint, it checks if the provided IdP name matches an enabled identity provider for that tenant:

- **Matching external IdP (e.g. `google`):** Wristband skips the Tenant Login Page entirely and redirects the user straight to that external IdP's login page (e.g. Google's login page).
- **Wristband IdP name:** Wristband displays the Tenant Login Page but shows only the Wristband email-based login form, hiding any external IdP buttons.
- **Unrecognized or invalid value:** Wristband ignores the hint and displays the Tenant Login Page as normal.

This is useful when your application already knows which identity provider a user should authenticate with, allowing you to skip the IdP selection step entirely and provide a more seamless login experience.

#### Return URLs

It is possible that users will try to access a location within your application that is not some default landing page. In those cases, they would expect to immediately land back at that desired location after logging in.  This is a better experience for the user, especially in cases where they have application URLs bookmarked for convenience.

Given that your frontend will redirect users to your Login Endpoint, you can either include it in your Login Config:

```python
response: Response = await wristband_auth.login(
    request=request, 
    config=LoginConfig(return_url="https://customer01.yourapp.io/settings/profile")
)
```

...or you can pass a `return_url` query parameter when redirecting to your Login Endpoint:

```sh
GET https://customer01.yourapp.io/auth/login?return_url=https://customer01.yourapp.io/settings/profile
```

The return URL is stored in the Login State Cookie, and it is available to you in your Callback Endpoint after the SDK's `callback()` method is done executing. You can choose to send users to that return URL (if necessary). The Login Config takes precedence over the query parameter in the event a value is provided for both.

Because anyone can put a `return_url` in a link to your Login Endpoint, `callback()` validates the return URL before returning it, to prevent open redirects. A relative URL (e.g. `/settings/profile`) is resolved against the callback request. An absolute URL is only kept if it uses the same protocol as the callback request and its hostname is either the hostname that served the callback request or your application's root domain. When Application-Level authorization requests are enabled with tenant subdomains, a return URL on your root domain is rewritten to the tenant's subdomain (e.g. `https://yourapp.io/settings` becomes `https://tenantA.yourapp.io/settings`). A return URL that fails validation is dropped, and `return_url` is `None` in the callback data. If your application runs behind a reverse proxy, see the `trust_proxy_headers` config in [Auth Configuration Options](#auth-configuration-options).

##### Return URL Preservation During Tenant Discovery

When the `login()` method cannot resolve a Tenant-Level domain from the request (via subdomain, query parameters, or defaults), what happens next depends on your `application_authorization_requests_enabled` configuration:

- **Enabled (default):** The SDK redirects to a Wristband Authorize Endpoint URL, and the return URL is preserved as part of the Login State Cookie for that request, the same way it is for a resolvable Tenant-Level login. No additional propagation step through a Tenant Discovery Page is required.
- **Disabled:** The SDK redirects to the `custom_application_login_page_url` if one is set, or to the Application-Level Login (Tenant Discovery) Page URL otherwise. Any return URL is passed along in the `state` query parameter of that redirect. After the user completes Tenant Discovery, Wristband redirects back to your Login Endpoint with the same `state` query parameter. To preserve the return URL, read it from `state` and pass it to `login()` through `LoginConfig`:

```python
@router.get('/login')
async def login(request: Request) -> Response:
    # After Tenant Discovery, Wristband sends the return URL back in the `state` query parameter, if set.
    return_url = request.query_params.get("state")
    return await wristband_auth.login(request, LoginConfig(return_url=return_url))
```

> [!NOTE]
> The `state` query parameter is limited to 512 characters. If the return URL is longer than that, it is dropped and the login flow continues without it.

<br>

### callback()

```python
async def callback(
    self,
    request: Request,
    resolve_redirect_url: Callable[[Request, CallbackData], Union[str, Awaitable[str]]],
) -> CallbackResult:
```

| Parameter | Type | Required | Description |
| --------- | ---- | -------- | ----------- |
| request | Request | Yes | The FastAPI request object. |
| resolve_redirect_url | Callable | Yes | A function that receives the request and the callback data, and returns the URL to send the user to after a successful login. It can be a regular function or an `async` function. |

```python
callback_result: CallbackResult = await wristband_auth.callback(
    request,
    lambda req, data: data.return_url or "<your_app_home_url>",
)
```

After a user authenticates on the Tenant-Level Login Page, Wristband will redirect to your FastAPI Callback Endpoint with an authorization code which can be used to exchange for an access token. It will also pass the state parameter that was generated during the Login Endpoint.

```sh
GET https://customer01.yourapp.io/auth/callback?state=f983yr893hf89ewn0idjw8e9f&code=shcsh90jf9wc09j9w0jewc
```

The SDK will validate that the incoming state matches the Login State Cookie, and then it will call the Wristband Token Endpoint to exchange the authorization code for JWTs. Lastly, it will call the Wristband Userinfo Endpoint to get any user data as specified by the `scopes` in your SDK configuration. The return type of the callback method is a `CallbackResult` containing the result of what happened during callback execution as well as any accompanying data.

The second argument, `resolve_redirect_url`, is a function that receives the request and the callback data, and returns the URL to send the user to after a successful login. The SDK sets that URL as the redirect location on the `response` in the `CallbackResult`.

- It only runs when the callback completes successfully.
- It can be a regular function or an `async` function (for example, to look up data in your own database).
- The URL can be absolute or a relative path (e.g. `/home`). A relative path is sent as-is in the `Location` header, and the browser resolves it against the URL it requested.
- Returning an empty value raises a `TypeError`.

For example, an async resolver that sends new users to an onboarding page:

```python
async def resolve_redirect_url(request: Request, data: CallbackData) -> str:
    has_onboarded = await db.has_completed_onboarding(data.user_info.user_id)
    return (data.return_url or "/home") if has_onboarded else "/onboarding"

callback_result = await wristband_auth.callback(request, resolve_redirect_url)
```

The callback method returns a discriminated union type `CallbackResult` that indicates whether the callback succeeded or requires a redirect. Both variants contain a ready-made redirect response with the Login State Cookie already cleared:

**CallbackResult Variants:**

| Type | Description | Fields |
| ---- | ----------- | ------ |
| `CompletedCallbackResult` | Callback successfully completed with authentication data | <ul><li>`type` (always `CallbackResultType.COMPLETED`)</li><li>`callback_data`</li><li>`response`</li></ul> |
| `RedirectRequiredCallbackResult` | Redirect required to retry authentication | <ul><li>`type` (always `CallbackResultType.REDIRECT_REQUIRED`)</li><li>`reason`</li><li>`response`</li></ul> |

<br>

**All Possible CallbackResult Fields:**

| CallbackResult Field | Type | Description |
| -------------------- | ---- | ----------- |
| type | `CallbackResultType`  | Enum representing the type of the callback result. |
| callback_data | `CallbackData` | The callback data received after authentication (`COMPLETED` result only). |
| reason | `CallbackFailureReason` | Specific reason why the callback failed and requires redirect (`REDIRECT_REQUIRED` result only). |
| response | Response | The redirect response your Callback Endpoint should return. For a `COMPLETED` result, it redirects to the URL returned by `resolve_redirect_url`, and the session you create with `session.from_callback()` is saved onto it by the `SessionMiddleware`. For a `REDIRECT_REQUIRED` result, it redirects to your Login Endpoint, and your Callback Endpoint should return it as-is, without creating a session or doing any other processing. |

<br>

**CallbackResultType Enum:**

| Value | Description |
| ----- | ----------- |
| `COMPLETED` | Indicates that the callback is successfully completed and data is available for creating a session. |
| `REDIRECT_REQUIRED` | Indicates that a redirect to the login endpoint is required. |

<br>

**CallbackFailureReason Enum:**

When a redirect is required, the `reason` field indicates why the callback failed:

| Value | Description |
| ------ | ----------- |
| `MISSING_LOGIN_STATE` | Login state cookie was not found (cookie expired or bookmarked callback URL) |
| `INVALID_LOGIN_STATE` | Login state validation failed: the Login State Cookie couldn't be decrypted, is older than 1 hour, or doesn't match the `state` query parameter (possible CSRF attack or cookie tampering) |
| `LOGIN_REQUIRED` | Wristband returned a login_required error (session expired or max_age elapsed) |
| `INVALID_GRANT` | Authorization code was invalid, expired, or already used |

<br>

**CallbackData:**

When the callback returns a `COMPLETED` result, all of the token and userinfo data also gets returned. This enables your application to create an application session for the user and then redirect them back into your application. The `CallbackData` is defined as follows:

| CallbackData Field | Type | Description |
| ------------------ | ---- | ----------- |
| access_token | str | The access token that can be used for accessing Wristband APIs as well as protecting your application's backend APIs. |
| custom_state | Optional[dict[str, Any]] | If you injected custom state into the Login State Cookie during the Login Endpoint for the current auth request, then that same custom state will be returned in this field. |
| expires_at | int | The absolute expiration time of the access token in milliseconds since the Unix epoch. The `token_expiration_buffer` SDK configuration is accounted for in this value. |
| expires_in | int | The duration from the current time until the access token is expired (in seconds). The `token_expiration_buffer` SDK configuration is accounted for in this value. |
| id_token | str | The ID token uniquely identifies the user that is authenticating and contains claim data about the user. |
| refresh_token | Optional[str] | The refresh token that renews expired access tokens with Wristband, maintaining continuous access to services. It is `None` if the Refresh Token grant type is disabled on your Wristband OAuth2 Client, or if the `offline_access` scope was not requested. |
| return_url | Optional[str] | The return URL that was provided during login, either through the `return_url` query parameter or `LoginConfig.return_url`. Your `resolve_redirect_url` function can redirect the user here so they land back on the page they originally tried to access. The value is validated before being returned (see [Return URLs](#return-urls)). It is `None` if no return URL was provided or if it failed validation, in which case you should redirect to a default page instead. |
| tenant_custom_domain | Optional[str] | The tenant custom domain for the tenant that the user belongs to. It is only present if a tenant custom domain was used during authentication. |
| tenant_name | str | The name of the tenant the user belongs to. |
| user_info | `UserInfo` | User information that is retrieved from the [Wristband Userinfo Endpoint](https://docs.wristband.dev/reference/userinfov1) and transformed to user-friendly field names that match the Wristband User entity naming convention. The exact fields that get returned are based on the scopes you configured in the SDK. |

<br>

**UserInfo:**

| UserInfo Field | Type | Always Returned | Description |
| -------------- | ---- | --------------- | ----------- |
| user_id | str | Yes | ID of the user. |
| tenant_id | str | Yes | ID of the tenant that the user belongs to. |
| application_id | str | Yes | ID of the application that the user belongs to. |
| identity_provider_name | str | Yes | Name of the identity provider. |
| full_name | Optional[str] | No | End-User's full name in displayable form (requires `profile` scope). |
| given_name | Optional[str] | No | Given name(s) or first name(s) of the End-User (requires `profile` scope). |
| family_name | Optional[str] | No | Surname(s) or last name(s) of the End-User (requires `profile` scope). |
| middle_name | Optional[str] | No | Middle name(s) of the End-User (requires `profile` scope). |
| nickname | Optional[str] | No | Casual name of the End-User (requires `profile` scope). |
| display_name | Optional[str] | No | Shorthand name by which the End-User wishes to be referred (requires `profile` scope). |
| picture_url | Optional[str] | No | URL of the End-User's profile picture (requires `profile` scope). |
| email | Optional[str] | No | End-User's preferred email address (requires `email` scope). |
| email_verified | Optional[bool] | No | True if the End-User's email address has been verified (requires `email` scope). |
| gender | Optional[str] | No | End-User's gender (requires `profile` scope). |
| birthdate | Optional[str] | No | End-User's birthday in YYYY-MM-DD format (requires `profile` scope). |
| time_zone | Optional[str] | No | End-User's time zone (requires `profile` scope). |
| locale | Optional[str] | No | End-User's locale as BCP47 language tag, e.g., "en-US" (requires `profile` scope). |
| phone_number | Optional[str] | No | End-User's telephone number in E.164 format (requires `phone` scope). |
| phone_number_verified | Optional[bool] | No | True if the End-User's phone number has been verified (requires `phone` scope). |
| updated_at | Optional[int] | No | Time the End-User's information was last updated as Unix timestamp (requires `profile` scope). |
| roles | Optional[List[`UserInfoRole`]] | No | The roles assigned to the user (requires `roles` scope). |
| custom_claims | Optional[dict[str, Any]] | No | Object containing any configured custom claims. |

<br>

**UserInfoRole:**

| UserInfoRole Field | Type | Description |
| ------------------ | ---- | ----------- |
| id | str | Globally unique ID of the role. |
| name | str | The role name (e.g., "app:app-name:admin"). |
| display_name | str | The human-readable display name for the role. |

<br>

#### Redirect Responses

There are certain scenarios where, instead of callback data, the SDK returns a `RedirectRequiredCallbackResult` whose `response` redirects to your Login Endpoint. The following are edge cases where this occurs:

- The Login State Cookie is missing by the time Wristband redirects back to the Callback Endpoint.
- The Login State Cookie can't be decrypted (tampered with, or encrypted with a different secret), or is older than 1 hour, even if the browser still sent it.
- The `state` query parameter sent from Wristband to your Callback Endpoint does not match the Login State Cookie.
- Wristband sends a `login_required` error to your Callback Endpoint via the `error` query parameter.
- The authorization code is invalid or expired when exchanging it for tokens (`invalid_grant`).

In all of these cases, the redirect points back to your FastAPI Login Endpoint for the same tenant, so a new login can start. If your application uses tenant subdomains, the tenant subdomain is used in the URL. Otherwise, the tenant is passed via the `tenant_name` query parameter. If a tenant custom domain was used, it is included via the `tenant_custom_domain` query parameter. The result also includes a `reason` field indicating which case occurred, and `resolve_redirect_url` is not called.

In these events, your Callback Endpoint should return the `response` as-is.

<br>

#### Error Parameters

Certain edge cases are possible where Wristband encounters an error during the processing of an auth request. These are the following query parameters that are sent for those cases to your Callback Endpoint:

| Query Parameter | Description |
| --------------- | ----------- |
| error | Indicates an error that occurred during the Login Workflow. |
| error_description | A human-readable description or explanation of the error to help diagnose and resolve issues more effectively. |

```sh
GET https://customer01.yourapp.io/auth/callback?state=f983yr893hf89ewn0idjw8e9f&error=login_required&error_description=User%20must%20re-authenticate%20because%20the%20specified%20max_age%20value%20has%20elapsed
```

The error types that get automatically resolved in the SDK are:

| Error | Description |
| ----- | ----------- |
| login_required | Indicates that the user needs to log in to continue. This error can occur in scenarios where the user's session has expired, the user is not currently authenticated, or Wristband requires the user to explicitly log in again for security reasons. |

For all other error types, the SDK will raise a `WristbandError` (containing the error and description) that your application can catch and handle. Typically, errors come from SDK configuration issues during development that should be addressed before release to production.

<br>

### logout()

```python
async def logout(self, request: Request, config: LogoutConfig = LogoutConfig()) -> Response:
```

| Parameter | Type | Required | Description |
| --------- | ---- | -------- | ----------- |
| request | Request | Yes | The FastAPI request object. |
| config | LogoutConfig | No | Optional configuration if your application needs custom behavior. |

When users of your application are ready to log out or their application session expires, your frontend should redirect the user to your FastAPI Logout Endpoint. If your application created a session, it should destroy the session before invoking the `wristband_auth.logout()` method.

```python
logout_config = LogoutConfig(
    refresh_token=session.refresh_token,
    tenant_name=session.tenant_name,
)

# Clear the user's session before completing logout.
session.clear()

return await wristband_auth.logout(request=request, config=logout_config)
```

```sh
GET https://customer01.yourapp.io/auth/logout
```

This method can also take an optional `LogoutConfig` argument:

| LogoutConfig Field | Type | Required | Description |
| ------------------ | ---- | -------- | ----------- |
| redirect_url | Optional[str] | No | Optional URL that Wristband redirects to after it finishes ending the user's authentication session on Wristband's side. This does not end your application's own session, which your app must clear itself. If a Tenant-Level domain cannot be determined during `logout()`, the SDK redirects to this URL. If no `redirect_url` is set in that case, the SDK redirects to your Login Endpoint URL (with the `{tenant_name}` subdomain removed if your `login_url` contains it), or to the Application-Level Login Page URL when `application_authorization_requests_enabled` is `False`. |
| refresh_token | Optional[str] | No | The refresh token to revoke during logout. Always pass this if your application uses refresh tokens, so the token can't be used to get new access tokens after the user logs out. |
| state | Optional[str] | No | Optional value that will be appended as a query parameter to the resolved logout URL, if provided. Maximum length of 512 characters. `logout()` raises a `ValueError` for a longer value before it does anything else, including revoking the refresh token. |
| tenant_custom_domain | Optional[str] | No | The tenant custom domain of the tenant the user belongs to, if that tenant has one. When set, `logout()` uses it to build the Tenant-Level Logout URL, and it takes priority over every other way of determining the tenant domain. |
| tenant_name | Optional[str] | No | The name of the tenant the user belongs to. When set, `logout()` uses it to build the Tenant-Level Logout URL. It takes priority over the `tenant_custom_domain` query parameter and the tenant name resolved from the request, but not over `LogoutConfig.tenant_custom_domain`. |

<br>

#### Which Domains Are Used in the Logout URL?

The SDK automatically determines the appropriate domain configuration when constructing the Wristband Logout URL, which your Logout Endpoint will redirect users to during the logout flow. The selection follows this precedence order, where the first five options all resolve to a Tenant-Level domain:

1. `tenant_custom_domain` in LogoutConfig: If provided, this takes top priority.
2. `tenant_name` in LogoutConfig: This takes the next priority if `tenant_custom_domain` is not present.
3. `tenant_custom_domain` query parameter: Evaluated if present and there is also no LogoutConfig provided for either `tenant_custom_domain` or `tenant_name`.
4. Tenant subdomain in the URL: Used if none of the above are present, your `login_url` contains the `{tenant_name}` placeholder, and the subdomain is present in the host.
5. `tenant_name` query parameter: Used as the final fallback.

As with `login()`, tenant names and tenant custom domains that aren't valid DNS names are ignored, and the next option in this order is used.

If none of these resolve a Tenant-Level domain, the SDK checks whether a `redirect_url` was provided in `LogoutConfig`. If so, it is used immediately as the destination, with no Wristband Logout Endpoint URL constructed.

When `redirect_url` is not provided, what happens depends on your `application_authorization_requests_enabled` configuration:

- **Enabled (the Wristband Dashboard default):** The SDK redirects to your application's own Login Endpoint URL to start a new Application-Level authorization flow. If your `login_url` contains the `{tenant_name}` placeholder, the SDK removes the `{tenant_name}` subdomain first (e.g. `https://{tenant_name}.yourapp.io/auth/login` becomes `https://yourapp.io/auth/login`). Otherwise, it uses the `login_url` as is.
- **Disabled:** The SDK redirects to the Application-Level Login (Tenant Discovery) Page URL. This is either the Wristband-hosted page (the default), or the `custom_application_login_page_url` if you configured a URL for self-hosting that page.

> [!NOTE]
> The `tenant_custom_domain` query parameter (#3) is validated against the Wristband Tenant Custom Domain Validation API. If the value is not a valid tenant custom domain for your application, it is ignored and skipped over during evaluation, and the SDK continues on to the next entry in the precedence order above.

<br>

#### Revoking Refresh Tokens

If your application requested refresh tokens during the Login Workflow (via the `offline_access` scope), it is crucial to revoke the user's access to that refresh token when logging out. Otherwise, the refresh token would still be valid and able to refresh new access tokens.  You should pass the refresh token into the LogoutConfig when invoking the `logout()` method, and the SDK will call to the [Wristband Revoke Token Endpoint](https://docs.wristband.dev/reference/revokev1) automatically.

<br>

#### Resolving Tenant Domains

Much like the Login Endpoint, Wristband requires your application specify a Tenant-Level domain when redirecting to the [Wristband Logout Endpoint](https://docs.wristband.dev/reference/logoutv1). If your application does not utilize tenant subdomains, then you can either explicitly pass a tenant name into the LogoutConfig:

```python
response: Response = await wristband_auth.logout(
    request=request,
    config=LogoutConfig(
        refresh_token="98yht308hf902hc90wh09",
        tenant_name="customer01"
    )
)
```

...or you can alternatively pass the `tenant_name` query parameter in your redirect request to Logout Endpoint:

```python
# Logout Request URL -> "https://yourapp.io/auth/logout?client_id=123&tenant_name=customer01"
response: Response = await wristband_auth.logout(
    request=request,
    config=LogoutConfig(refresh_token="98yht308hf902hc90wh09")
)
```

If your application uses tenant subdomains, then passing the `tenant_name` field to the LogoutConfig is not required since the SDK will automatically parse the subdomain from the URL as long as your `login_url` contains the `{tenant_name}` placeholder.

<br>

#### Tenant Custom Domains

If you have a tenant that relies on a tenant custom domain, then you can either explicitly pass it into the LogoutConfig:

```python
response: Response = await wristband_auth.logout(
    request=request,
    config=LogoutConfig(
        refresh_token="98yht308hf902hc90wh09",
        tenant_custom_domain="customer01.com"
    )
)
```

...or you can alternatively pass the `tenant_custom_domain` query parameter in your redirect request to Logout Endpoint:

```python
# Logout Request URL -> "https://yourapp.io/auth/logout?client_id=123&tenant_custom_domain=customer01.com"
response: Response = await wristband_auth.logout(
    request=request,
    config=LogoutConfig(refresh_token="98yht308hf902hc90wh09")
)
```

If your application supports a mixture of tenants that use tenant subdomains and tenant custom domains, then you should consider passing both the tenant names and tenant custom domains (either via LogoutConfig or by query parameters) to ensure all use cases are handled by the SDK.

<br>

#### Preserving State After Logout

The `state` field in the `LogoutConfig` allows you to preserve application state through the logout flow.

```python
response: Response = await wristband_auth.logout(
    request=request,
    config=LogoutConfig(
        refresh_token="98yht308hf902hc90wh09",
        tenant_name="customer01",
        state="user_initiated_logout"
    )
)
```

The `state` value gets appended as a query parameter to the Wristband Logout Endpoint URL:

```sh
https://customer01.auth.yourapp.io/api/v1/logout?client_id=123&state=user_initiated_logout
```

After logout completes, Wristband will redirect to your configured redirect URL (either your Login Endpoint by default, or a custom logout redirect URL if configured) with the `state` parameter included:

```sh
https://yourapp.io/auth/login?tenant_name=customer01&state=user_initiated_logout
```

This is useful for tracking logout context, displaying post-logout messages, or handling different logout scenarios. The `state` value is limited to 512 characters and will be URL-encoded automatically.

<br>

#### Custom Logout Redirect URL

Some applications might require the ability to land on a different page besides the Login Page after logging a user out. You can add the `redirect_url` field to the LogoutConfig, and doing so will tell Wristband to redirect to that location after it finishes processing the logout request on Wristband's side.

```python
response: Response = await wristband_auth.logout(
    request=request,
    config=LogoutConfig(
        refresh_token="98yht308hf902hc90wh09",
        tenant_name="customer01",
        redirect_url="https://custom-logout.com"
    )
)
```

<br>

### refresh_token_if_expired()

```python
async def refresh_token_if_expired(self, refresh_token: str, expires_at: int) -> Optional[TokenData]:
```

| Argument | Type | Required | Description |
| -------- | ---- | -------- | ----------- |
| expires_at | int | Yes | Unix timestamp in milliseconds at which the token expires. |
| refresh_token | str | Yes | The refresh token used to send to Wristband when access tokens expire in order to receive new tokens. |

If your application is using access tokens generated by Wristband either to make API calls to Wristband or to protect other backend APIs, then your application needs to ensure that access tokens don't expire until the user's session ends.  You can use the refresh token to generate new access tokens.

```python
token_data: Optional[TokenData] = await wristband_auth.refresh_token_if_expired(
    refresh_token="98yht308hf902hc90wh09",
    expires_at=1710707503788
)
```

If the `refresh_token_if_expired()` method finds that your token has not expired yet, it will return `None` as the value, which means your auth middleware can simply continue forward as usual. The token is refreshed once the current time reaches `expires_at`. An `expires_at` of `0` is a valid expiration in the past, so the token is refreshed. A `TypeError` is raised if `expires_at` is missing or negative.

If Wristband rejects the refresh token (for example, it expired or was revoked), a `WristbandError` with the `invalid_refresh_token` error code is raised.

The `TokenData` is defined as follows:

| TokenData Field | Type | Description |
| --------------- | ---- | ----------- |
| access_token | str | The access token that can be used for accessing Wristband APIs as well as protecting your application's backend APIs. |
| expires_at | int | The absolute expiration time of the access token in milliseconds since the Unix epoch. The `token_expiration_buffer` SDK configuration is accounted for in this value. |
| expires_in | int | The duration from the current time until the access token is expired (in seconds). The `token_expiration_buffer` SDK configuration is accounted for in this value. |
| id_token | str | The ID token uniquely identifies the user that is authenticating and contains claim data about the user. |
| refresh_token | Optional[str] | The refresh token that renews expired access tokens with Wristband, maintaining continuous access to services. |

<br>

## Session Management

The SDK provides encrypted cookie-based session management via the `SessionMiddleware`. Sessions are automatically attached to `request.state.session` on every request and provide a dict-like interface for storing user data. All session data is encrypted with Fernet (AES-128-CBC with an HMAC-SHA256 signature) before being stored in a session cookie. Each encryption key is derived from your whole secret using HKDF-SHA256. Fernet also encrypts a timestamp into the cookie, and the SDK rejects session cookies older than `max_age`, so a copied session cookie stops working when the session would have expired, even if a browser would still send it.

Whenever a response writes or deletes session cookies (because `save()` or `clear()` was called during the request), the SDK also sets `Cache-Control: no-store` and `Pragma: no-cache` on that response, replacing any existing values. A response that carries session cookies is specific to one user, so this prevents browsers and shared caches (CDNs, proxies) from storing it and serving it to someone else. Responses that don't touch the session are left as is.

<br>

### Session Configuration

Configure session behavior when adding the middleware:

```python
app.add_middleware(
    SessionMiddleware,
    # Session cookie configs
    secret_key="your-secret-key",
    session_cookie_name="session",
    session_cookie_domain=".example.com",
    max_age=3600,
    path="/",
    same_site=SameSiteOption.STRICT,
    secure=True,
    # Optional CSRF token protection configs
    enable_csrf_protection=True,
    csrf_cookie_name="CSRF-TOKEN",
    csrf_cookie_domain=".example.com",
)
```

| Parameter | Type | Required | Default | Description |
| --------- | ---- | -------- | ------- | ----------- |
| secret_key | str or List[str] | Yes | N/A | Secret key(s) used for encrypting and decrypting session cookie data. <br><br>**Single string:** Used for both encryption and decryption. <br><br>**List of strings:** First key encrypts new sessions, all keys tried for decryption (enables key rotation). Example: `[os.getenv("NEW_SECRET"), os.getenv("OLD_SECRET")]` <br><br>Secrets must be at least 32 characters for security. Use cryptographically random strings (you can generate secrets with: `python3 -c \"import secrets; print(secrets.token_urlsafe(32))\"`). Max of 3 secrets allowed: a `ValueError` is raised at startup if you pass more. |
| session_cookie_name | str | No | `session` | The name of the session cookie to set in the response. |
| session_cookie_domain | Optional[str] | No | `None` | Cookie domain attribute. Controls which domains can access the cookie. <br><br>**`None`:** Cookie only sent to current domain. <br><br>**`".example.com"`:** Cookie sent to example.com and all subdomains. <br><br>**`"app.example.com"`:** Cookie only sent to app.example.com. |
| max_age | int | No | 3600 (1 hour) | Session expiration time in seconds. Determines how long a session remains valid. After this time, the session cookie expires and users must re-authenticate. Example: `86400` for 24 hours, `604800` for 7 days. |
| path | str | No | `"/"` | Cookie path attribute. Specifies which URL paths can access the cookie. Default `"/"` means all paths. |
| secure | bool | No | `True` | Cookie Secure flag. If `True`, cookie is only sent over HTTPS connections. <br><br>**Security recommendation:** Always use `True` in production. Only set to `False` for local development over HTTP if necessary. |
| same_site | `SameSiteOption` | No | `SameSiteOption.LAX` | Cookie SameSite setting. Controls whether cookies are sent on cross-site requests. <br><br>**`SameSiteOption.STRICT`:** Cookies only sent for same-site requests (recommended, when possible). <br><br>**`SameSiteOption.LAX`:** Cookies sent for same-site requests plus top-level navigation GET requests (good balance). <br><br>**`SameSiteOption.NONE`:** Cookies sent for all requests (requires `secure=True`; use with CSRF token protection enabled; use only if you know what you are doing). |
| enable_csrf_protection | bool | No | `False` | Enable CSRF protection by generating and validating CSRF tokens. This one setting controls both: the auth dependencies (`create_session_auth_dependency()` and `create_auth_dependency()` with `AuthStrategy.SESSION`) validate CSRF tokens whenever it's `True`. <br><br>**Recommendation:** Only enable if you use `SameSiteOption.NONE` or want defense-in-depth. The default `SameSiteOption.LAX` (or `SameSiteOption.STRICT`) provides sufficient CSRF protection for most cases. <br><br>**When enabled:** CSRF token is automatically generated after authentication (via `session.save()`), stored in both session and a separate cookie, and must be included in request headers for server validation. <br><br>**When disabled:** No CSRF tokens or cookies are generated. |
| csrf_cookie_name | str | No | `CSRF-TOKEN` | Name of the CSRF cookie. Only used if `enable_csrf_protection` is `True`. |
| csrf_cookie_domain | Optional[str] | No | `None` | Domain for CSRF cookie. Follows same rules as `session_cookie_domain` option. Falls back to `session_cookie_domain` value if not specified. Only used if `enable_csrf_protection` is `True`. |

> [!TIP]
> **Cross-Origin Requests**: If your frontend makes requests from a different subdomain (e.g., `app.example.com` calling APIs on `api.example.com`), you may need to set `csrf_cookie_domain=".example.com"` (with the leading dot) to allow the CSRF cookie to be accessible across subdomains. The session cookie should typically remain more restrictive.

<br>

### The Session Object

Once `SessionMiddleware` is configured, every request automatically has a session object attached at `request.state.session`. You can access this session object in two ways:

1. Via the `Session` Protocol (**preferred**) - Provides IDE autocomplete and type checking
2. Directly via `request.state.session` - Standard, untyped access to the session

#### Understanding Session State

Sessions start empty. All base session fields are Optional because the session begins with no data. Session fields are only populated when you either:

- Call `session.from_callback(callback_data)` after successful authentication (automatically sets all auth-related fields)
- Manually set fields and call `session.save()` to persist them

This means before authentication, fields like `user_id`, `access_token`, etc. will be set to `None`.

#### Base Session Fields

These fields are automatically populated when you call `session.from_callback()` after successful Wristband authentication:

| Session Field | Type | Description |
| ------------- | ---- | ----------- |
| is_authenticated | Optional[bool] | Whether the user is authenticated (set to `True` by `from_callback()`). |
| access_token | Optional[str] | JWT access token for making authenticated API calls to Wristband and other services. |
| expires_at | Optional[int] | Token expiration timestamp (milliseconds since Unix epoch). Accounts for `token_expiration_buffer` from SDK config. |
| user_id | Optional[str] | Unique identifier for the authenticated user. |
| tenant_id | Optional[str] | Unique identifier for the tenant that the user belongs to. |
| tenant_name | Optional[str] | Name of the tenant that the user belongs to. |
| identity_provider_name | Optional[str] | Name of the identity provider that the user belongs to. |
| csrf_token | Optional[str] | CSRF token for request validation. Token value is automatically generated by `from_callback()` or `save()` if the `enable_csrf_protection` session configuration is `True`. |
| refresh_token | Optional[str] | Refresh token for obtaining new access tokens when they expire. Only present if `offline_access` scope was requested during authentication. |
| tenant_custom_domain | Optional[str] | Custom domain for the tenant, if configured. Only present if a tenant custom domain was used during authentication. |

#### Extending the Session Protocol

You can extend the `Session` Protocol to add type hints for any custom session fields you want to include in the user's session. This gives you full IDE autocomplete and type checking for both base and custom fields:

```python
# src/models.py
from typing import Optional, Protocol
from wristband.fastapi_auth import Session

class MySession(Session, Protocol):
    """Extended session with custom fields."""
    role: Optional[str]
    preferences: Optional[dict]
    last_login: Optional[int]
```

Then use your custom session type in route handlers:

```python
from fastapi import Depends, Request
from wristband.fastapi_auth import get_session

from .models import MySession

# Using typed dependency injection
@router.get("/profile")
async def get_profile(session: MySession = Depends(get_session)):
    return {
        "userId": session.user_id,  # Base field - fully typed
        "role": session.role  # Custom field - fully typed
    }
```

<br>

### get_session Dependency

```python
def get_session(request: Request) -> Session:
```

The SDK provides the `get_session` [FastAPI dependency](https://fastapi.tiangolo.com/tutorial/dependencies/) for accessing session data in your route handlers.

> [!WARNING]
> This dependency does not perform authentication or CSRF validation. Use it only when you've already protected the route with `require_session_auth` at the router level, or when you need access to session data for non-protected routes.

```python
from fastapi import Depends
from wristband.fastapi_auth import get_session, Session

@router.get("/profile")
async def get_profile(session: Session = Depends(get_session)):
    return { "userId": session.user_id }
```

#### Exceptions

The `get_session` dependency can raise an exception for the following scenarios:

| Exception Type | Condition |
| -------------- | --------- |
| RuntimeError | If `SessionMiddleware` is not registered in the application. |

<br>

### Session Access Patterns

Sessions support standard dictionary operations **and** attribute-style access for getting, setting, checking, and deleting values. These examples work with both `request.state.session` and the typed `Session` dependency obtained via `Depends(get_session)` or `Depends(require_session_auth)`.

```python
# Set values (dict-style)
session["user_id"] = "123"
session["cart"] = {"items": [], "total": 0}

# Set values (attribute-style)
session.user_id = "123"
session.cart = {"items": [], "total": 0}

# Get values (dict-style)
user_id = session["user_id"]
cart = session.get("cart")  # Returns None if missing
role = session.get("role", "guest")  # With default

# Get values (attribute-style)
user_id = session.user_id
cart = session.cart  # Returns None if missing

# Check existence
if "cart" in session:
    cart = session["cart"]

# Delete values (dict-style)
del session["old_key"]

# Iterate over keys
for key in session:
    print(f"{key}: {session[key]}")

# Get number of items
item_count = len(session)
```

<br>

#### Limitations

**JSON Serialization:** All values stored in the session must be JSON-serializable. Attempting to store non-serializable values (like functions, file objects, or custom class instances) will raise a `ValueError`.

**Size Limit:** Sessions are limited to 4KB total, including encryption overhead and cookie attributes. This limit is enforced by the browser per [RFC 6265](https://datatracker.ietf.org/doc/html/rfc6265). If your session data exceeds this limit, a `ValueError` is raised with details about the data size and overhead. If you need to store larger amounts of data, consider:
- Storing only essential data in the session (IDs, tokens, minimal user info)
- Using a database-backed session library (like starsessions)
- Storing large data in a database and keeping only a reference ID in the session

<br>

### Session API

#### session.get()

```python
def get(self, key: str, default: Any = None) -> Any:
```

Get a session value with an optional default.

```python
user_id = session.get("user_id")
role = session.get("role", "guest")
```

<br>

#### session.to_dict()

Get a shallow copy of all session data as a dictionary.

```python
session_data = session.to_dict()
# Returns: {"user_id": "123", "tenant_id": "abc", ...}
```

<br>

#### session.from_callback()

Create a session from Wristband callback data after successful authentication. This is a convenience method that automatically:

- Extracts a core subset of user and tenant info from callback data
- Marks the session for persistence in an encrypted session cookie
- Generates a CSRF token to store in both the session and CSRF cookies if the `enable_csrf_protection` session config is `True`

| Parameters | Type | Required | Default | Description |
| ---------- | ---- | -------- | ------- | ----------- |
| callback_data | `CallbackData` | Yes | N/A | The callback data from `wristband_auth.callback()`. A `ValueError` is raised if `callback_data` is None or `callback_data.user_info` is missing. |
| custom_fields | Optional[Dict[str, Any]] | No | None | Additional fields to store. A `ValueError` is raised if `custom_fields` aren't JSON-serializable. |

```python
@router.get('/callback')
async def callback(request: Request, session: Session = Depends(get_session)) -> Response:
    callback_result = await wristband_auth.callback(request, lambda req, data: data.return_url or "/")

    if isinstance(callback_result, RedirectRequiredCallbackResult):
        return callback_result.response

    # Basic usage
    session.from_callback(callback_result.callback_data)

    # With custom fields
    session.from_callback(
        callback_data=callback_result.callback_data,
        custom_fields={
            "role": "admin",
            "preferences": {"theme": "dark"},
            "last_login": 1735689600000
        }
    )

    return callback_result.response
```

The following fields from the callback data are automatically stored in the session:

- `is_authenticated` (always set to `True`)
- `access_token`
- `expires_at`
- `user_id` (from `callback_data.user_info.user_id`)
- `tenant_id` (from `callback_data.user_info.tenant_id`)
- `tenant_name`
- `identity_provider_name` (from `callback_data.user_info.identity_provider_name`)
- `csrf_token` (auto-generated CSRF token only if `enable_csrf_protection=True`)
- `refresh_token` (only if `offline_access` scope was requested)
- `tenant_custom_domain` (only if a tenant custom domain was used during authentication)

<br>

#### session.save()

Mark the session for persistence. This refreshes the cookie expiration time (implementing rolling sessions - extending session expiration on each request) and saves any modifications made to session data. Use `save()` when manually modifying session data or when you want to keep sessions alive based on user activity. It will also generate a CSRF token to store in both the session and CSRF cookies if the `enable_csrf_protection` session config is `True`. The response that writes the session cookie also gets `Cache-Control: no-store` and `Pragma: no-cache` headers.

```python
# After modifying session
session.last_activity = time.time()
session.save()

# Extend session without modification (rolling sessions)
if session.get("is_authenticated"):
    session.save()
```

<br>

#### session.clear()

Delete the session and clear all cookies (both session and CSRF). Use this when logging users out. The response that deletes the cookies also gets `Cache-Control: no-store` and `Pragma: no-cache` headers.

```python
@router.get("/logout")
async def logout(session: Session = Depends(get_session)):
    # Destroy session and CSRF cookies
    session.clear()

    # ...
```

<br>

#### session.get_session_response()

Create a `SessionResponse` for Wristband frontend SDKs. This method is typically used in your Session Endpoint.  An `HTTPException` with 401 status is raised if `tenant_id` or `user_id` are missing from the session.

| Parameters | Type | Required | Default | Description |
| ---------- | ---- | -------- | ------- | ----------- |
| metadata | Optional[Dict[str, Any]] | No | None | Custom metadata to include **(must be JSON-serializable)**. |

```python
from fastapi import APIRouter, Depends
from wristband.fastapi_auth import Session, SessionResponse

from auth.wristband import require_session_auth

@router.get("/api/auth/session")
async def get_session_response(session: Session = Depends(require_session_auth)) -> SessionResponse:
    return session.get_session_response(
        metadata={
            "name": session.full_name,
            "preferences": session.preferences
        }
    )
```

##### SessionResponse

Returned by `get_session_response()`. The response format matches what Wristband frontend SDKs expect from Session Endpoints.

| SessionResponse Field | Type | Description | Serialized As |
| --------------------- | ---- | ----------- | ------------- |
| user_id | str | The ID of the user who authenticated. | `userId` |
| tenant_id | str | The ID of the tenant that the authenticated user belongs to. | `tenantId` |
| metadata | Optional[Dict[str, Any]] | Any included custom session metadata. Defaults to an empty dict if none was provided. | `metadata` |

<br>

#### session.get_token_response()

Create a `TokenResponse` for Wristband frontend SDKs. This method is typically used in your Token Endpoint. An `HTTPException` with 401 status is raised if `access_token` or `expires_at` are missing from the session.

```python
from fastapi import APIRouter, Depends
from wristband.fastapi_auth import Session, TokenResponse

from auth.wristband import require_session_auth

@router.get("/api/auth/token")
async def get_token_response(session: Session = Depends(require_session_auth)) -> TokenResponse:
    return session.get_token_response()
```

##### TokenResponse

Returned by `get_token_response()`. The response format matches what Wristband frontend SDKs expect from Token Endpoints.

| TokenResponse Field | Type | Description | Serialized As |
| ------------------- | ---- | ----------- | ------------- |
| access_token | str | The access token that can be used for accessing Wristband APIs as well as protecting your application's backend APIs. | `accessToken` |
| expires_at | int | The absolute expiration time of the access token in milliseconds since the Unix epoch. The `token_expiration_buffer` SDK configuration is accounted for in this value. | `expiresAt` |

<br>

### CSRF Protection

CSRF (Cross-Site Request Forgery) protection helps prevent unauthorized actions by validating that requests originate from your application's frontend. When enabled, the SDK implements the [Synchronizer Token Pattern](https://docs.wristband.dev/docs/csrf-protection-for-backend-servers) using a dual-cookie approach.

When you create a session using `from_callback()` or `save()` and the `enable_csrf_protection` session middleware config is `True`, the SDK:

1. **Generates a CSRF token** - A cryptographically secure random token is created (32 random bytes, as 64 hex characters)
2. **Stores the token in two places:**
   - **Session cookie** (encrypted, HttpOnly) - Contains the CSRF token as part of the encrypted session data
   - **CSRF cookie** (unencrypted, readable by JavaScript) - Contains the same CSRF token in plaintext

This dual-cookie approach follows the [Synchronizer Token Pattern](https://docs.wristband.dev/docs/csrf-protection-for-backend-servers):

This dual-cookie approach ensures:
- The session cookie proves the user is authenticated (server-side validation)
- The CSRF cookie must be read by your frontend and sent in request headers (client-side participation)
- An attacker cannot forge requests because they cannot read cookies from your domain due to the browser's Same-Origin Policy

#### Enabling CSRF Protection

To enable CSRF protection, set `enable_csrf_protection=True` on the `SessionMiddleware` and use the `require_session_auth` dependency (or the `AuthStrategy.SESSION` strategy with `require_auth`) on your protected routes:

```python
# src/main.py

# ...

# Enable CSRF in the session middleware configuration
app.add_middleware(
    SessionMiddleware,
    secret_key="<your-secret>",
    enable_csrf_protection=True,  # <-- Enable CSRF protection
)
```

```python
# src/auth/wristband.py

# ...

require_session_auth = wristband_auth.create_session_auth_dependency(
    csrf_header_name="X-CSRF-TOKEN",  # Optional: Set custom CSRF header name to validate against
)
```

When `enable_csrf_protection` is `True` on the `SessionMiddleware` and you use the `require_session_auth` dependency created by `wristband_auth.create_session_auth_dependency()` (or the `AuthStrategy.SESSION` strategy with the dependency created by `wristband_auth.create_auth_dependency()`), CSRF validation happens automatically on every request. There is no separate setting on the dependencies. If CSRF validation fails, an `HTTPException` with 403 Forbidden status is raised. Tokens are compared in constant time.

> [!NOTE]
> CSRF validation is primarily for state-changing operations (POST, PUT, DELETE). GET requests can use `require_session_auth` for authentication without CSRF concerns, though the CSRF token will still be validated if present in the request headers.

```python
# CSRF is validated automatically when using require_session_auth
@router.post("/api/v1/data")
async def update_data(session: Session = Depends(require_session_auth)):
    # By the time your handler runs, CSRF has been validated
    session.data = "new_data"
    session.save()
    return {"status": "success"}
```

<br>

#### Frontend Implementation

Your frontend must read the CSRF token from the CSRF cookie and include it in a CSRF header (i.e., `X-CSRF-TOKEN`) for all state-changing requests. For example:

```javascript
// Read CSRF token from cookie
const csrfToken = document.cookie
  .split('; ')
  .find(row => row.startsWith('CSRF-TOKEN='))
  ?.split('=')[1];

// Include in requests
fetch('/api/protected-endpoint', {
  method: 'POST',
  headers: {
    'X-CSRF-TOKEN': csrfToken,
    'Content-Type': 'application/json'
  },
  body: JSON.stringify({ data: 'example' })
});
```

<br>

## Auth Dependencies

The SDK provides [FastAPI dependencies](https://fastapi.tiangolo.com/tutorial/dependencies/) for protecting your routes with authentication. These dependencies support session-based authentication, JWT bearer token authentication, and multi-strategy authentication (combining both).

<br>

### Session-Based Authentication

Session-based authentication validates users via encrypted session cookies. Use this for traditional web applications where users log in through your application's UI.

#### require_session_auth (`create_session_auth_dependency()`)

```python
def create_session_auth_dependency(
    self,
    csrf_header_name: str = "X-CSRF-TOKEN"
) -> Callable[[Request], Awaitable[Session]]:
```

By calling the `create_session_auth_dependency()` method on your `WristbandAuth` instance, you can create a reusable FastAPI dependency for protecting routes with session-based authentication. It validates the user's session, enforces CSRF protection (if enabled on the `SessionMiddleware`), and automatically refreshes expired access tokens when needed.

```python
# src/main.py
# One setting turns CSRF on for both token generation and validation
app.add_middleware(SessionMiddleware, secret_key="...", enable_csrf_protection=True)

# src/auth/wristband.py
require_session_auth = wristband_auth.create_session_auth_dependency(csrf_header_name="X-CSRF-TOKEN")
```

**Configuration:**

| Parameter | Type | Required | Default | Description |
| --------- | ---- | -------- | ------- | ----------- |
| csrf_header_name | str | No | `X-CSRF-TOKEN` | The HTTP request header name to read the CSRF token from, when `enable_csrf_protection` is `True` on the `SessionMiddleware`. Must match the header name your frontend uses when sending CSRF tokens. |

**Authentication Flow:**

When the dependency is invoked on a request, it performs the following steps:

1. Verifies the session exists and the user is authenticated
2. Validates the CSRF token from the specified header matches the session token (if `enable_csrf_protection` is `True` on the `SessionMiddleware`)
3. Checks if the access token has expired and refreshes it if necessary
4. Updates the session with new token data when refresh occurs
5. Saves the session to persist changes (implements rolling sessions), which also sets `Cache-Control: no-store` and `Pragma: no-cache` on the response

<br>

##### Using the Dependency

You can apply the session auth dependency at the router level or individual endpoint level.

> **⚠️ Warning**
>
> Avoid combining router-level and route-level protection within the same router. Doing so will trigger authentication and CSRF validation twice for every request.
>
> If you want to apply router-level protection but still need typed access to the user's session inside endpoints, inject the `get_session` dependency at the endpoint level instead of using `require_session_auth` twice.

**Router-Level Authentication**
```python
# src/routes/protected_routes.py
from fastapi import APIRouter, Depends
from auth.wristband import require_session_auth

# All routes in this router will require authentication
router = APIRouter(dependencies=[Depends(require_session_auth)])

@router.get("/protected-resource-01")
async def get_protected_resource_01():
    pass

@router.get("/protected-resource-02")
async def get_protected_resource_02():
    pass
```

**Endpoint-Level Authentication**
```python
# src/routes/mixed_routes.py
from fastapi import APIRouter, Depends
from auth.wristband import require_session_auth

router = APIRouter()

@router.get("/public-resource")
async def get_public_resource():
    # No authentication required
    pass

@router.get("/protected-resource", dependencies=[Depends(require_session_auth)])
async def get_protected_resource():
    # Authentication required; No Session access needed
    pass

@router.get("/another-protected-resource")
async def get_another_protected_resource(session: Session = Depends(require_session_auth)):
    # Authentication required; Session access from dependency injection
    print(f"User ID --> {session.user_id}")
```

##### Exceptions

The `require_session_auth` dependency can raise an exception for the following scenarios:

| Exception Type | Condition |
| -------------- | --------- |
| RuntimeError | If `SessionMiddleware` is not registered in the application. |
| HTTPException (401) | If the session is not authenticated or token refresh fails. |
| HTTPException (403) | If CSRF token validation fails |

<br>

### JWT Bearer Token Authentication

JWT authentication validates users via Bearer tokens in the `Authorization` header. Use this for API-first applications, mobile apps, or when your frontend stores access tokens client-side.

<br>

#### require_jwt_auth (`create_jwt_auth_dependency()`)

```python
def create_jwt_auth_dependency(
    self,
    jwks_cache_max_size: Optional[int] = None,
    jwks_cache_ttl: Optional[int] = None
) -> Callable[[Request], Awaitable[JWTAuthResult]]:
```

The `create_jwt_auth_dependency()` method creates a reusable FastAPI dependency for protecting routes with JWT bearer token authentication. It validates tokens using Wristband's JWKS endpoint and caches public keys for performance. This dependency is powered by the [@wristband/python-jwt](https://github.com/wristband-dev/python-jwt) SDK.

```python
# src/auth/wristband.py
require_jwt_auth = wristband_auth.create_jwt_auth_dependency(
    jwks_cache_max_size=50,
    jwks_cache_ttl=3600000  # 1 hour, in milliseconds
)
```

**Configuration:**

| Parameter | Type | Required | Default | Description |
| --------- | ---- | -------- | ------- | ----------- |
| `jwks_cache_max_size` | `int` | No | `20` | Maximum number of JSON Web Keys (JWKs) to cache in memory. Uses LRU (Least Recently Used) eviction. The default is sufficient for most cases. |
| `jwks_cache_ttl` | `int` | No | `None` (infinite) | How long JWKs stay cached, in milliseconds, before refresh. The default (keys stay cached until evicted by size) is sufficient for most cases. Example: `3600000` for 1 hour cache TTL. |

**Authentication Flow:**

When the dependency is invoked on a request, it performs the following steps:

1. Extracts JWT token from `Authorization: Bearer <token>` header
2. Verifies signature using cached JWKS from Wristband
3. Validates claims (expiration, issuer, etc.)
4. Returns `JWTAuthResult` containing decoded payload and raw token

After successful JWT authentication, the decoded payload and raw token are available:

```python
from fastapi import APIRouter, Depends
from wristband.fastapi_auth import JWTAuthResult
from auth.wristband import require_jwt_auth

router = APIRouter()

@router.get("/orders")
async def get_orders(auth: JWTAuthResult = Depends(require_jwt_auth)):
    # Access JWT claims
    user_id = auth.payload.sub
    
    # Access raw JWT token for downstream API calls
    bearer_token = auth.jwt
    
    return {"orders": [], "user_id": user_id}
```

<br>

##### Using the Dependency

Apply the JWT auth dependency the same way as session auth - at router or endpoint level:

**Router-Level Protection:**
```python
from fastapi import APIRouter, Depends
from auth.wristband import require_jwt_auth

router = APIRouter(dependencies=[Depends(require_jwt_auth)])

@router.get("/api-resource-01")
async def get_api_resource_01():
    pass
```

**Endpoint-Level Protection:**
```python
from fastapi import APIRouter, Depends
from wristband.fastapi_auth import JWTAuthResult
from auth.wristband import require_jwt_auth

router = APIRouter()

@router.get("/api-resource", dependencies=[Depends(require_jwt_auth)])
async def get_api_resource():
    # Authentication required; No JWT access needed
    pass

@router.get("/another-api-resource")
async def get_another_api_resource(jwt_result: JWTAuthResult = Depends(require_jwt_auth)):
    # Authentication required; JWT access from dependency injection
    user_id = jwt_result.payload.sub
    return {"user_id": user_id}
```

<br>

##### Exceptions

The `require_jwt_auth` dependency can raise exceptions for the following scenarios:

| Exception Type | Condition |
| -------------- | --------- |
| `HTTPException (401)` | If the token is missing, malformed, invalid, or expired. |

<br>

### Multi-Strategy Authentication

Multi-strategy authentication supports more than one authentication method on the same routes, for requests that carry one credential or the other. Use this when you need to support both session-based web users and JWT-based API clients in the same application.

A strategy is skipped only when its credential is missing: no `Authorization` header for `JWT`, or no session cookie for `SESSION`. When a credential is present and fails, the request is rejected right away, and later strategies aren't tried.

<br>

#### require_auth (`create_auth_dependency()`)

```python
def create_auth_dependency(
    self,
    strategies: List[AuthStrategy],
    session_config: Optional[SessionAuthConfig] = None,
    jwt_config: Optional[JWTAuthConfig] = None
) -> Callable[[Request], Awaitable[AuthResult]]:
```

The `create_auth_dependency()` method creates a reusable FastAPI dependency that checks multiple authentication strategies in the order specified, using the first credential the request carries.

```python
# src/auth/wristband.py
from wristband.fastapi_auth import AuthStrategy, SessionAuthConfig, JWTAuthConfig

# SESSION or JWT, whichever credential the request carries.
# CSRF validation is turned on with SessionMiddleware(enable_csrf_protection=True).
require_auth = wristband_auth.create_auth_dependency(
    strategies=[AuthStrategy.SESSION, AuthStrategy.JWT],
    session_config=SessionAuthConfig(csrf_header_name="X-CSRF-TOKEN"),
    jwt_config=JWTAuthConfig(
        jwks_cache_max_size=50,
        jwks_cache_ttl=3600000  # 1 hour, in milliseconds
    )
)
```

**Configuration:**

| Parameter | Type | Required | Default | Description |
| --------- | ---- | -------- | ------- | ----------- |
| strategies | List[`AuthStrategy`] | Yes | N/A | Array of authentication strategies to check in sequential order. At least one strategy is required. Available strategies: `AuthStrategy.SESSION`, `AuthStrategy.JWT` |
| session_config | `SessionAuthConfig` | No | `None` | Configuration for session-based authentication. Only used when `AuthStrategy.SESSION` is included in strategies. |
| jwt_config | `JWTAuthConfig` | No | `None` | Configuration for JWT authentication. Only used when `AuthStrategy.JWT` is included in strategies. |

**SessionAuthConfig:**

| Field | Type | Default | Description |
| ----- | ---- | ------- | ----------- |
| `csrf_header_name` | `str` | `"X-CSRF-TOKEN"` | Header name containing CSRF token, when `enable_csrf_protection` is `True` on the `SessionMiddleware`. |

**JWTAuthConfig:**

| Field | Type | Default | Description |
| ----- | ---- | ------- | ----------- |
| `jwks_cache_max_size` | `int` | `20` | Maximum number of JWKs to cache. |
| `jwks_cache_ttl` | `int` | `None` | Time-to-live for cached JWKs in milliseconds. When not set, keys stay cached until evicted by size. |

**Authentication Flow:**

The dependency checks each strategy in order:

- **`JWT`:** If the request has no `Authorization` header, skip to the next strategy. If it has one that fails (e.g. not `Bearer`, or an expired or invalid token), stop and raise a 401.
- **`SESSION`:** If the request has no session cookie, skip to the next strategy. If it has one that fails, stop and raise that failure: 401 if the session isn't authenticated or the token refresh fails, or 403 if CSRF validation fails.
- **Every strategy skipped:** raise a 401.

The request goes through as soon as a strategy succeeds, and the dependency returns an `AuthResult` indicating which strategy succeeded.

| Configured strategies | Request sent | Response |
| --------------------- | ------------ | -------- |
| `SESSION`, `JWT` | Session only, CSRF header wrong | 403 |
| `SESSION`, `JWT` | Bearer token only, valid | 200 (`SESSION` skipped) |
| `SESSION`, `JWT` | Bearer token only, expired | 401 |
| `SESSION`, `JWT` | Both, CSRF header wrong, token valid | 403 (`SESSION` fails first, `JWT` isn't tried) |
| `JWT`, `SESSION` | Both, token expired, session valid | 401 (`JWT` fails first, `SESSION` isn't tried) |
| Either order | Neither | 401 |

**Strategy Order:**

The order only matters when a request carries both credentials, since the first one present decides the result:
```python
# Use the JWT when the request has an Authorization header, otherwise the session
strategies=[AuthStrategy.JWT, AuthStrategy.SESSION]

# Use the session when the request has a session cookie, otherwise the JWT
strategies=[AuthStrategy.SESSION, AuthStrategy.JWT]
```

<br>

##### Using the Dependency

After successful authentication, use `AuthResult` to determine which strategy succeeded and access the appropriate data:

```python
from fastapi import APIRouter, Depends
from wristband.fastapi_auth import AuthResult, AuthStrategy
from auth.wristband import require_auth

router = APIRouter()

@router.get("/protected")
async def protected_resource(auth: AuthResult = Depends(require_auth)):
    # Handle different auth strategies
    if auth.strategy == AuthStrategy.SESSION:
        user_id = auth.session.user_id
        access_token = auth.session.access_token
    elif auth.strategy == AuthStrategy.JWT:
        user_id = auth.jwt_result.payload.sub
        access_token = auth.jwt_result.jwt
    
    return {
        "user_id": user_id,
        "auth_method": auth.strategy.value
    }
```

**Router-Level Protection:**
```python
router = APIRouter(dependencies=[Depends(require_auth)])

@router.get("/resource-01")
async def get_resource_01():
    pass
```

**Endpoint-Level Protection:**
```python
@router.get("/resource", dependencies=[Depends(require_auth)])
async def get_resource():
    # Authentication required; No auth data access needed
    pass

@router.get("/another-resource")
async def get_another_resource(auth: AuthResult = Depends(require_auth)):
    # Authentication required; Auth data from dependency injection
    if auth.strategy == AuthStrategy.SESSION:
        print(f"Session user: {auth.session.user_id}")
    pass
```

<br>

##### Exceptions

The `require_auth` dependency can raise exceptions for the following scenarios:

| Exception Type | Condition |
| -------------- | --------- |
| `ValueError` | If strategies list is empty, contains duplicates, or contains invalid strategy-specific configuration. |
| `RuntimeError` | If `SessionMiddleware` is not registered (when using `AuthStrategy.SESSION`). |
| `HTTPException (401)` | If the first credential present fails authentication or token refresh, or if the request carries no credential for any strategy. |
| `HTTPException (403)` | If CSRF validation fails (when using `AuthStrategy.SESSION` with `enable_csrf_protection=True` on the `SessionMiddleware`). |

<br>

### Auth Dependency Error Handling

The auth dependencies automatically handle authentication failures by raising an `HTTPException`:

- **401 Unauthorized** - Either no valid session found (`SESSION` strategy only), no valid JWT found (`JWT` strategy only), or token refresh failed (`SESSION` strategy only)
- **403 Forbidden** - CSRF validation failed (`SESSION` strategy only, if CSRF enabled)
- **500 Internal Server Error** - Unexpected error during authentication, such as `SessionMiddleware` not being registered

FastAPI returns its default error body for these responses (e.g. `{"detail": "Unauthorized"}`).

Your frontend should treat 401 and 403 responses as signals that the user must re-authenticate:

```typescript
async function makeAuthenticatedRequest(url: string, options: RequestInit = {}) {
  try {
    const response = await fetch(url, {
      ...options,
      credentials: 'include', // Include cookies
      headers: {
        'X-CSRF-TOKEN': getCsrfToken(), // Your function to read CSRF cookie
        ...options.headers,
      },
    });

    // Handle authentication errors
    if (response.status === 401 || response.status === 403) {
      // Redirect to login - user needs to re-authenticate
      window.location.href = '/api/auth/login';
      return;
    }

    if (!response.ok) {
      throw new Error(`HTTP error! status: ${response.status}`);
    }

    return await response.json();
  } catch (error) {
    console.error('Request failed:', error);
    throw error;
  }
}
```

<br>

## Debug Logging

The SDK includes some debug-level logging for troubleshooting authentication and session issues. To enable debug logs in your FastAPI application, configure the logger for the Wristband SDK:

```python
# src.main.py
import logging

# Configure your app's logging
logging.basicConfig(
    level=logging.INFO,
    format="[%(asctime)s] %(levelname)s in %(name)s: %(message)s"
)

# Enable DEBUG logs for Wristband SDK
logging.getLogger("wristband.fastapi_auth").setLevel(logging.DEBUG)
```

<br>

## Related Wristband SDKs

This SDK builds upon and integrates with other Wristband SDKs to provide a complete authentication solution:

**[@wristband/python-jwt](https://github.com/wristband-dev/python-jwt)**

This SDK leverages the Wristband Python JWT SDK for JWT validation when using JWT authentication strategies. It handles JWT signature verification, token parsing, and JWKS key management. The JWT SDK functions are also re-exported from this package, allowing you to use them directly for custom JWT validation scenarios beyond the built-in authentication dependencies. Refer to that GitHub repository for more information on JWT validation configuration and options.

**[@wristband/react-client-auth](https://github.com/wristband-dev/react-auth)**

For handling client-side authentication and session management in your React frontend, check out the Wristband React Client Auth SDK. It integrates seamlessly with this backend SDK by consuming the Session and Token endpoints you create. Refer to that GitHub repository for more information on frontend authentication patterns.

<br>

## Wristband Multi-Tenant FastAPI Demo App

You can check out the [Wristband FastAPI demo app](https://github.com/wristband-dev/fastapi-demo-app) to see this SDK in action. Refer to that GitHub repository for more information.

<br/>

## Questions

Reach out to the Wristband team at <support@wristband.dev> for any questions regarding this SDK.

<br/>
