# Directus SSO - Mobile & Web OAuth Proxy

This extension provides optimized OAuth callback and logout endpoints for Directus, supporting both **Mobile App Deep Linking** and **Web Browser SSO** (Single Sign-On) with automatic detection.

## 🚀 Features

- **Unified Callbacks**: Handle both Keycloak and Google OAuth redirects in one place.
- **Smart Detection**: Automatically detects if the request comes from a mobile app or a web browser.
- **Resilient Authentication**:
  - **Cookie Brute-Force**: Tries multiple session cookies to handle domain conflicts.
  - **Mega Brute-Force**: Scans all cookies for valid JWT tokens if named lookups fail.
  - **Refresh Fallback**: Automatically attempts to use refresh tokens if the session is expired.
- **Dynamic Deep Linking**: Support for multi-tenant mobile apps via `app_scheme` and `app_path` parameters.
- **Seamless Logout**: Terminate both Directus and Keycloak sessions simultaneously.

## 📦 Installation

1. **Copy to extensions folder:**
   Ensure this project is in your Directus `extensions/endpoints/sso` directory.

2. **Install dependencies & build:**
   ```bash
   npm install
   npm run build
   ```

3. **Restart Directus**: The extension will be loaded automatically.

## 🔌 Endpoints

- **Health Check:** `GET /sso/health`
- **Keycloak Callback:** `GET /sso/mobile-callback`
- **Google Callback:** `GET /sso/google-callback`
- **Logout Proxy:** `POST /sso/mobile-logout`
- **Refresh:** `POST /sso/refresh` with `{ "refresh_token": "…" }`. Exchanges a refresh token issued by this extension for a new pair: `{ "data": { "access_token", "refresh_token", "expires" } }` (`expires` in **milliseconds**, matching Directus core's `/auth/refresh`; note that login callbacks `/sso/keycloak-callback` and `/sso/apple-token` return `expires` in **seconds**). Core's `/auth/refresh` does not know these tokens. 401 = sign in again; 503 = keep the session and retry.
- **Revoke Sessions:** `POST /sso/revoke-sessions` with `{ "user_id": "…" }`, admins only. Signs a person out of every device: refresh tokens issued so far are refused, their Directus and Keycloak sessions end. An access token already issued works until it expires. Note: `POST /sso/mobile-logout` does not revoke stateless refresh tokens issued by this extension; use `/sso/revoke-sessions` to revoke across all devices.

## ⚙️ Configuration

Add these variables to your Directus `.env` file:

```env
# Directus Public URL
PUBLIC_URL=https://directus.example.com

# Keycloak Configuration
KEYCLOAK_URL=https://keycloak.example.com
KEYCLOAK_REALM=production
KEYCLOAK_CLIENT_ID=admin-cli
KEYCLOAK_ADMIN_USER=admin
KEYCLOAK_ADMIN_PASSWORD=your-password

# Mobile App Defaults
MOBILE_APP_SCHEME=myapp
MOBILE_APP_CALLBACK_PATH=/auth/callback
GOOGLE_CALLBACK_PATH=/auth/callback/google

# Web SSO Settings
COOKIE_DOMAIN=.example.com
COOKIE_SECURE=true
COOKIE_SAME_SITE=lax
SESSION_COOKIE_NAME=directus_session_token
REFRESH_TOKEN_COOKIE_NAME=directus_refresh_token
DEFAULT_ROLE_ID=your-default-role-uuid

# Token lifetimes in days (defaults: 7 and 30). SSO_REFRESH_TOKEN_DAYS is how long a person may
# stay away before signing in again. Shorten SSO_ACCESS_TOKEN_DAYS only once every client renews
# through /sso/refresh: the others are signed out when it runs out.
SSO_ACCESS_TOKEN_DAYS=7
SSO_REFRESH_TOKEN_DAYS=30

# Apple Configuration
# Supports single ID or comma-separated list for multi-app setups
APPLE_CLIENT_ID=net.goyong.irapat,com.finsnapmobile.app
```

### 🍎 Apple Authentication Note

Unlike Google (which uses Directus's native settings), the **Apple Native Token Flow** (`/apple-token`) manages user creation within this extension. 

- **Multiple Client IDs**: You can specify multiple bundle IDs in `APPLE_CLIENT_ID` as a comma-separated list. This is useful if you have multiple mobile apps using the same backend.
- **Permissions**: You **must** provide a `DEFAULT_ROLE_ID` in your environment variables to ensure new Apple users are assigned the correct permissions.

## 📱 Mobile Usage

In your mobile app (e.g., React Native / Expo), point your OAuth login to Directus but use the proxy callbacks:

### 1. Keycloak Flow
```javascript
const loginUrl = `${DIRECTUS_URL}/auth/login/keycloak?redirect_uri=${DIRECTUS_URL}/sso/mobile-callback`;
```

### 2. Google Flow
```javascript
const loginUrl = `${DIRECTUS_URL}/auth/login/google?redirect_uri=${DIRECTUS_URL}/sso/google-callback`;
```

### 3. Dynamic App Redirection
If you have multiple apps or environments, you can override the scheme/path:
```javascript
const loginUrl = `${DIRECTUS_URL}/auth/login/google?redirect_uri=${DIRECTUS_URL}/sso/google-callback&app_scheme=alternateapp&app_path=/custom/callback`;
```

## 🌐 Web SSO Usage

For browser-based apps, simply navigate to the login endpoints. The extension will set the appropriate cookies and redirect the user:

```javascript
// Navigates to Directus login, then redirects back to your dashboard with session cookies set
window.location.href = `${DIRECTUS_URL}/auth/login/keycloak?redirect_uri=https://dashboard.example.com`;
```

## 🔐 Security Note

This extension facilitates session bridging. Ensure `COOKIE_SECURE=true` is used in production and `COOKIE_DOMAIN` is correctly scoped to your parent domain (e.g., `.example.com`) to enable SSO between subdomains.

---
Built with ❤️ for Directus.
