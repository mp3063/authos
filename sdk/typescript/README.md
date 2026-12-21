# @authos/client

A small browser client for signing a single-page application in to AuthOS with OpenID Connect. It uses the authorization code flow with PKCE (S256) as a public client, validates the `id_token` with [`oauth4webapi`](https://github.com/panva/oauth4webapi), refreshes access tokens and signs out through the AuthOS `end_session_endpoint`.

It has no client secret option. Confidential server applications should use a server-side OIDC library or the `authos/laravel-socialite` package instead.

The package is ESM-only: `import` it, or use a bundler.

## Register the application

In the AuthOS admin panel, create an application with:

- client type `public` (no secret is issued, PKCE is required);
- the exact redirect URI your app handles the callback on, for example `https://app.example.com/callback`;
- the exact post-logout redirect URI, if you want AuthOS to send the user back after signing out;
- the `authorization_code` and `refresh_token` grant types.

## Install

```bash
npm install @authos/client
```

## Use

```ts
import { createAuthosClient } from '@authos/client'

const authos = createAuthosClient({
  issuer: 'https://auth.example.com',
  clientId: 'your-client-id',
  redirectUri: 'https://app.example.com/callback',
  postLogoutRedirectUri: 'https://app.example.com/signed-out',
  apiOrigins: ['https://api.example.com'],
})

await authos.login()

// on the redirect URI page
const session = await authos.handleRedirectCallback()
console.log(session.claims.sub)

const response = await authos.fetch('https://api.example.com/me')

authos.logout()
```

- `login({ prompt?, state? })` loads discovery, keeps the PKCE verifier, `state` and `nonce` in `sessionStorage` and sends the browser to the authorize endpoint.
- `handleRedirectCallback(url = location.href)` checks `state`, exchanges the code and validates the `id_token` (signature through `jwks_uri`, `iss`, `aud`, `exp`, `nonce`) before storing the session. The stored PKCE values are removed whether it succeeds or not.
- `getSession()` returns the stored session or `null`. `expiresAt` is a timestamp in milliseconds.
- `getAccessToken()` returns the access token, refreshing it once it is within 30 seconds of expiry. Concurrent callers share one refresh request. If AuthOS rejects the refresh token (`invalid_grant`) the session is cleared and `null` is returned; a network error keeps the session and is rethrown. A refreshed `id_token` for a different `sub` clears the session and throws `invalid_id_token`.
- `fetch(input, init)` adds `Authorization: Bearer …` and, on a `401`, refreshes and retries once. It sends the token only to the issuer's origin and the origins listed in `apiOrigins`; any other URL throws `origin_not_allowed`. Use the platform `fetch` for third-party URLs.
- `logout()` clears the local session at once (a refresh still in flight does not bring it back) and then navigates to the `end_session_endpoint` with `id_token_hint`, `client_id` and `post_logout_redirect_uri`. It returns a promise that rejects with `discovery_failed` if discovery fails or has no `end_session_endpoint`; the AuthOS session is then still signed in.

`scope` defaults to `openid profile email`. An `http://` issuer is refused with `discovery_failed` unless you pass `allowInsecureRequests: true`, which is only for a local development server:

```ts
createAuthosClient({
  issuer: 'http://authos.test',
  clientId: 'your-client-id',
  redirectUri: 'http://localhost:5173/callback',
  allowInsecureRequests: true,
})
```

## Storage

Tokens are kept in memory by default, so a reload signs the user out of the app (not out of AuthOS: `login()` then usually completes without a password prompt). To survive reloads within the tab, use the `sessionStorage` adapter, which any script on the page can read:

```ts
import { createAuthosClient, sessionStorageAdapter } from '@authos/client'

createAuthosClient({ issuer, clientId, redirectUri, storage: sessionStorageAdapter('my-app.session') })
```

Any object with `get()`, `set(session)` and `clear()` can be passed as `storage`.

## Errors

Failures raised by the client are `AuthosError` instances with a `code`:

| code | when |
| --- | --- |
| `state_mismatch` | the callback `state` does not match a sign-in started in this tab |
| `login_required` | the authorize response is `login_required` (for example after `prompt: 'none'`), or `fetch` was called without a session |
| `invalid_id_token` | the `id_token` failed validation, or a refreshed one names a different user |
| `origin_not_allowed` | `fetch` was called for a URL outside the issuer's origin and `apiOrigins` |
| `discovery_failed` | the discovery document could not be loaded, does not match the issuer or lacks a needed endpoint, or the issuer is `http://` without `allowInsecureRequests` |

Other OAuth errors (for example `access_denied`) are passed through as `oauth4webapi` errors.

## Develop

```bash
npm install
npx vitest run
npx tsc --noEmit
npx tsup
```

### End-to-end check against a running AuthOS

`test/e2e.test.ts` is skipped unless `AUTHOS_ISSUER` is set; an `http://` issuer runs with `allowInsecureRequests`. Without other variables it checks discovery, the JWKS and the authorize URL the client builds, none of which writes data (`AUTHOS_REDIRECT_URI`, default `http://localhost:5173/callback`, only goes into that URL):

```bash
AUTHOS_ISSUER=http://authos.test npx vitest run test/e2e.test.ts
```

Signing in is an interactive browser flow, so the refresh check needs a refresh token and the user's `sub` from a real sign-in of a public application. **It consumes that refresh token**: AuthOS rotates it, so the token you pass stops working after the run:

```bash
AUTHOS_ISSUER=http://authos.test \
AUTHOS_CLIENT_ID=your-public-client-id \
AUTHOS_REFRESH_TOKEN=a-refresh-token \
AUTHOS_SUB=the-user-id \
npx vitest run test/e2e.test.ts
```
