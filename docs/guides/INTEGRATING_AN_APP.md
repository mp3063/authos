# Integrating an Application with AuthOS

AuthOS is an OpenID Connect provider. Any application that speaks the authorization code flow with PKCE can use it for sign-in: AuthOS shows a hosted login page, then returns an authorization code, an access token, a refresh token and a signed `id_token`.

Throughout this guide `https://auth.example.com` stands for your AuthOS installation. Its **issuer** is the `APP_URL` of that installation, without a trailing slash.

## 1. Register the application

In the admin panel open **Applications** and create one.

| Field | What to enter |
| --- | --- |
| Client Type | `confidential` (default) for a server-side app that can keep a secret. `public` for a single-page or native app: no secret is issued and PKCE is forced on. The type cannot be changed after creation. |
| Redirect URIs | Every URI your app receives the authorization response on (up to 10). The `redirect_uri` you send must match one of them exactly. |
| Post-Logout Redirect URIs | Where AuthOS may send the user after signing out (up to 10). Matched exactly. |
| Allowed Grant Types | `authorization_code` and `refresh_token`. A public client cannot use `password` or `client_credentials`. |
| Is active | Inactive applications cannot sign anyone in. |

The same fields exist on `POST /api/v1/applications` (`redirect_uris`, `post_logout_redirect_uris`, `allowed_grant_types`, `settings.client_type`).

Application settings (`settings`):

| Setting | Default | Meaning |
| --- | --- | --- |
| `client_type` | `confidential` | `confidential` or `public`. |
| `require_pkce` | `true` | Authorize requests must carry `code_challenge_method=S256` and a valid `code_challenge`. `plain` is never accepted. Always on for public clients. |
| `auto_approve` | `false` | `true` skips the consent screen. |

In the panel these are entries of **Application Settings** (`require_pkce` is pre-filled; add `auto_approve` as a key if you need it). Type `true` or `false` as the value; anything else is ignored (`auto_approve` stays off, `require_pkce` stays on). Through the API they go under `settings` and are validated as booleans.

The client ID is shown on the application. For a confidential client the **client secret is shown once**, when the application is created or the secret is regenerated; AuthOS stores only a hash, so copy it then. A public client has no secret, and regenerating one is refused.

### Who may sign in

A user may sign in to an application only if both are true:

- the user belongs to the same organization as the application;
- the user has been granted access to the application (application page, **Users** tab, **Grant access**; the user's **Applications** tab; or `POST /api/v1/applications/{id}/users` with `user_id`).

There is no super-admin bypass. Other users see an "Access denied" page and no authorization code is issued.

### The hosted login page

Unauthenticated users are sent to `/login` on AuthOS and returned to the authorize request afterwards. The page supports:

- email and password;
- the MFA challenge, and MFA enrollment when the organization has `require_mfa` on;
- social sign-in, but only for accounts already linked to that provider; set `HOSTED_SOCIAL_LOGIN=false` on the AuthOS server to turn it off. A user without a linked account signs in with a password first and connects the provider from their profile.

Hosted social sign-in is on by default. The API and admin panel social logins link a provider account to an existing user by email only when the provider verified that email, so a provider account cannot plant a link to someone else's account. When it is off the page shows no social buttons and refuses the hosted social flow.

The pages carry the organization's logo, colour and name from its branding settings. Custom CSS is not applied.

## 2. Discovery

Everything an OIDC library needs is in the discovery document:

```
GET https://auth.example.com/.well-known/openid-configuration
```

`/api/.well-known/openid-configuration` serves the same document. It lists these endpoints:

| Key | URL |
| --- | --- |
| `authorization_endpoint` | `/oauth/authorize` |
| `token_endpoint` | `/oauth/token` |
| `userinfo_endpoint` | `/api/v1/oauth/userinfo` |
| `jwks_uri` | `/api/v1/oauth/jwks` |
| `end_session_endpoint` | `/oauth/logout` |

It also advertises `response_types_supported: ["code"]`, `code_challenge_methods_supported: ["S256"]`, `id_token_signing_alg_values_supported: ["RS256"]` and `token_endpoint_auth_methods_supported: ["client_secret_basic", "client_secret_post", "none"]` (`none` is for public clients).

## 3. TypeScript quick start (browser SPA)

`@authos/client` is a public client: authorization code with PKCE (S256), `id_token` validation, token refresh and logout. Register the application as `public` with `authorization_code` and `refresh_token` grants, then:

```ts
import { createAuthosClient } from '@authos/client'

const authos = createAuthosClient({
  issuer: 'https://auth.example.com',
  clientId: 'your-client-id',
  redirectUri: 'https://app.example.com/callback',
  postLogoutRedirectUri: 'https://app.example.com/signed-out',
})

await authos.login()

// on the redirect URI page
const session = await authos.handleRedirectCallback()
console.log(session.claims.sub)

const response = await authos.fetch('https://api.example.com/me')

await authos.logout()
```

Notes:

- The SPA fetches discovery, the JWKS and `/oauth/token` cross-origin, so add the SPA's origin (`https://app.example.com`) to the application's Allowed Origins; that is enough for the OAuth and discovery endpoints. Calling other AuthOS API endpoints from the browser also needs the origin in `CORS_ALLOWED_ORIGINS` on the AuthOS server (comma-separated, default `*`). Without either, the browser blocks discovery and the SDK fails with `discovery_failed`.
- The default scope is `openid profile email`.
- Tokens are kept in memory. A reload signs the user out of the app but not out of AuthOS. Pass `storage: sessionStorageAdapter('my-app.session')` to survive reloads, knowing any script on the page can then read the tokens.
- `getAccessToken()` refreshes the token shortly before it expires. If the refresh token is rejected the session is cleared. A refreshed `id_token` for a different `sub` is rejected with `invalid_id_token`.
- `logout()` returns a promise. It clears the local session first, then navigates to the end-session endpoint. It rejects with `discovery_failed` if discovery fails; the AuthOS session is then still signed in.
- An `http://` issuer is refused (`discovery_failed`) unless you pass `allowInsecureRequests: true`. Use that only against a local development server.
- Errors are `AuthosError` with a `code`: `state_mismatch`, `login_required`, `invalid_id_token`, `discovery_failed`.

See `sdk/typescript/README.md` for the full API.

## 4. Laravel quick start (server-side app)

`authos/laravel-socialite` adds an `authos` Socialite driver for confidential clients. Register the application as `confidential` and keep its secret in your app's environment.

```bash
composer require authos/laravel-socialite
```

`config/services.php`:

```php
'authos' => [
    'issuer' => env('AUTHOS_ISSUER'),
    'client_id' => env('AUTHOS_CLIENT_ID'),
    'client_secret' => env('AUTHOS_CLIENT_SECRET'),
    'redirect' => env('AUTHOS_REDIRECT_URI'),
],
```

Routes:

```php
Route::get('/auth/redirect', fn () => Socialite::driver('authos')->redirect());

Route::get('/auth/callback', function () {
    $user = Socialite::driver('authos')->user();

    $user->getId();     // sub
    $user->getName();
    $user->getEmail();
    $user->getAvatar(); // null when unset
    $user->id_token;    // store it to sign the user out of AuthOS later
});
```

Endpoints come from the discovery document, cached for one hour. PKCE (`S256`) is always on and the scope defaults to `openid profile email`. The package reads the profile from the userinfo endpoint; it does not validate the `id_token`, so treat `$user->id_token` only as the hint for logout. See `sdk/laravel/README.md`.

## 5. Any standard OIDC library

Point the library at the discovery URL, or configure it by hand:

| Setting | Value |
| --- | --- |
| Issuer | `https://auth.example.com` (the AuthOS `APP_URL`) |
| Client ID | the application's client ID |
| Client secret | the secret shown at creation; none for a public client |
| Response type | `code` |
| PKCE method | `S256` |
| Scopes | `openid profile email` |
| Redirect URI | one of the registered redirect URIs, exactly |
| Token endpoint auth | `client_secret_basic` or `client_secret_post` (confidential); `none` (public, send `client_id` in the body) |
| ID token signature | RS256, keys from `jwks_uri` |

The `id_token` carries `iss`, `aud` (the client ID), `sub`, `exp` and `iat`, plus your `nonce` when the authorize request sent one. `auth_time` is included only when AuthOS knows when the user signed in: it is set by the hosted login, and omitted when the session started elsewhere (for example the admin panel login, or a remember-me cookie re-authenticating the user). Send a `nonce` with the authorize request. An `id_token` returned from a refresh carries neither `nonce` nor `auth_time`. Only the authorization code and refresh token grants return an `id_token`; the password grant does not. If the application has a list of allowed scopes, it must include `openid`. Refresh tokens rotate: every refresh returns a new refresh token and a new `id_token`, and the old refresh token stops working.

## 6. Logout

Send the browser to the end-session endpoint:

```
GET https://auth.example.com/oauth/logout
    ?id_token_hint=<id_token>
    &post_logout_redirect_uri=https://app.example.com/signed-out
    &state=<state>
```

- With a valid `id_token_hint` whose `sub` is the signed-in user, AuthOS signs out immediately. Without a hint, or with a hint for a different user, it shows a confirmation page first.
- The browser is redirected to `post_logout_redirect_uri` only when it exactly matches an entry in the application's post-logout redirect URIs and the application is active. `state` is appended to it. Otherwise a "signed out" page is shown.
- A hint that is not signed by AuthOS, has another issuer, or names a different `client_id` is answered with `400 invalid_request`.
- `POST` with the same form fields also works. A cross-site POST arrives without the AuthOS session cookie, so it is answered with `303 See Other` to the `GET` form with the same parameters, which the browser then sends with the cookie.
- This ends the AuthOS web session only. Revoking tokens already issued to your app, and ending your own app's session, are up to you.
- The web session also ends by itself: after `SESSION_LIFETIME` minutes without a request, or sooner when the user's organization sets `session_timeout` (seconds, 300 to 86400). The next authorize request then asks the user to sign in, or answers `login_required` with `prompt=none`. Tokens already issued to your app stay valid.

## 7. Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| `401` JSON `{"error": "invalid_client", "error_description": "Client authentication failed"}` on `/oauth/authorize` | The application is inactive, or the `redirect_uri` is not registered exactly as sent (scheme, host, path, trailing slash). |
| `invalid_client` on `/oauth/token` | Wrong or missing client ID, or a wrong client secret. Confidential clients must authenticate with the secret; the secret was shown once, so regenerate it if lost. |
| "Confirm your email address before you sign in" on the login page, or `403` with `email_confirmation_required` from the API | The user signed up through the open link of an organization and has not opened the link in the confirmation mail. A sign-in with the right password sends the mail again (at most once in five minutes). Invited users do not need this. |
| "Access denied" page (HTTP `403`) | The user is in another organization, or has not been granted access to the application. Grant it on the application's Users tab. Attempts are logged as `oauth_access_denied`. |
| Redirect back with `error=invalid_request&error_description=S256 PKCE required` | `require_pkce` is on (always for public clients) and the request has no `code_challenge_method=S256`, uses `plain`, or the `code_challenge` is not a 43 to 128 character base64url string. Send an S256 challenge and the matching `code_verifier` at the token endpoint. |
| `400` instead of an error redirect | The `redirect_uri` is missing or unregistered; AuthOS never redirects errors to an unregistered URI. |
| Redirect back with `error=access_denied` | The user pressed Cancel on the consent screen. Set `auto_approve` to `true` to skip consent for a first-party app. |
| Social button says to sign in with a password | The account is not linked to that provider. Sign in with a password, then connect the provider from the profile page. |
| Logout shows a confirmation page | No valid `id_token_hint` for the signed-in user was sent. |
| Logout does not return to your app | `post_logout_redirect_uri` does not exactly match a registered post-logout URI, or the application is inactive. |
