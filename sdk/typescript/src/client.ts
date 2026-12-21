import * as oauth from 'oauth4webapi'
import { AuthosError } from './errors'
import { memoryStorage, type Session, type TokenStorage } from './storage'

export interface AuthosClientOptions {
  issuer: string
  clientId: string
  redirectUri: string
  scope?: string
  postLogoutRedirectUri?: string
  storage?: TokenStorage
  allowInsecureRequests?: boolean
  apiOrigins?: string[]
}

export interface LoginOptions {
  prompt?: string
  state?: string
}

export interface AuthosClient {
  login(options?: LoginOptions): Promise<void>
  handleRedirectCallback(url?: string): Promise<Session>
  getSession(): Session | null
  getAccessToken(): Promise<string | null>
  fetch(input: RequestInfo, init?: RequestInit): Promise<Response>
  logout(): Promise<void>
}

interface PendingLogin {
  codeVerifier: string
  state: string
  nonce: string
}

const REFRESH_LEEWAY_MS = 30_000

export function createAuthosClient(options: AuthosClientOptions): AuthosClient {
  const issuer = new URL(options.issuer)
  const client: oauth.Client = { client_id: options.clientId }
  const clientAuth = oauth.None()
  const scope = options.scope ?? 'openid profile email'
  const storage = options.storage ?? memoryStorage()
  const pendingLoginKey = `authos.login.${options.clientId}`
  const http = { [oauth.allowInsecureRequests]: options.allowInsecureRequests === true }
  let metadata: Promise<oauth.AuthorizationServer> | null = null
  let refreshing: Promise<Session | null> | null = null
  let generation = 0
  const tokenOrigins = new Set([issuer.origin, ...(options.apiOrigins ?? []).map((origin) => new URL(origin).origin)])

  function discover(): Promise<oauth.AuthorizationServer> {
    metadata ??= oauth
      .discoveryRequest(issuer, http)
      .then((response) => oauth.processDiscoveryResponse(issuer, response))
      .catch((error: unknown) => {
        metadata = null
        throw new AuthosError('discovery_failed', 'Could not load the AuthOS discovery document.', { cause: error })
      })

    return metadata
  }

  function endpoint(as: oauth.AuthorizationServer, name: 'authorization_endpoint' | 'end_session_endpoint'): URL {
    const url = as[name]

    if (typeof url !== 'string') {
      throw new AuthosError('discovery_failed', `The discovery document has no ${name}.`)
    }

    return new URL(url)
  }

  function takePendingLogin(): PendingLogin | null {
    const stored = sessionStorage.getItem(pendingLoginKey)
    sessionStorage.removeItem(pendingLoginKey)

    try {
      return stored === null ? null : (JSON.parse(stored) as PendingLogin)
    } catch {
      return null
    }
  }

  async function processTokens(
    as: oauth.AuthorizationServer,
    response: Response,
    process: () => Promise<oauth.TokenEndpointResponse>,
  ): Promise<oauth.TokenEndpointResponse> {
    try {
      const tokens = await process()

      if (tokens.id_token !== undefined) {
        await oauth.validateApplicationLevelSignature(as, response, http)
      }

      return tokens
    } catch (error) {
      if (error instanceof oauth.OperationProcessingError || error instanceof oauth.UnsupportedOperationError) {
        throw new AuthosError('invalid_id_token', 'The token response did not carry a valid id_token.', { cause: error })
      }

      throw error
    }
  }

  function toSession(tokens: oauth.TokenEndpointResponse, previous: Session | null): Session {
    const claims = oauth.getValidatedIdTokenClaims(tokens) ?? previous?.claims
    const idToken = tokens.id_token ?? previous?.idToken

    if (claims === undefined || idToken === undefined) {
      throw new AuthosError('invalid_id_token', 'The token response did not carry an id_token.')
    }

    return {
      accessToken: tokens.access_token,
      refreshToken: tokens.refresh_token ?? previous?.refreshToken ?? null,
      idToken,
      expiresAt: tokens.expires_in === undefined ? claims.exp * 1000 : Date.now() + tokens.expires_in * 1000,
      claims,
    }
  }

  async function refreshSession(): Promise<Session | null> {
    const startedIn = generation
    const current = storage.get()

    if (current?.refreshToken == null) {
      storage.clear()

      return null
    }

    const as = await discover()
    let tokens: oauth.TokenEndpointResponse

    try {
      const response = await oauth.refreshTokenGrantRequest(as, client, clientAuth, current.refreshToken, http)
      tokens = await processTokens(as, response, () => oauth.processRefreshTokenResponse(as, client, response))
    } catch (error) {
      if (error instanceof oauth.ResponseBodyError && error.error === 'invalid_grant') {
        if (generation !== startedIn) {
          return null
        }

        if (storage.get()?.refreshToken !== current.refreshToken) {
          return storage.get()
        }

        storage.clear()

        return null
      }

      throw error
    }

    if (generation !== startedIn) {
      return null
    }

    if (storage.get()?.refreshToken !== current.refreshToken) {
      return storage.get()
    }

    const session = toSession(tokens, current)

    if (session.claims.sub !== current.claims.sub) {
      storage.clear()

      throw new AuthosError('invalid_id_token', 'The refreshed id_token is for a different user.')
    }

    storage.set(session)

    return session
  }

  function refresh(): Promise<Session | null> {
    if (refreshing === null) {
      const started: Promise<Session | null> = refreshSession().finally(() => {
        if (refreshing === started) {
          refreshing = null
        }
      })
      refreshing = started
    }

    return refreshing
  }

  async function getAccessToken(): Promise<string | null> {
    const session = storage.get()

    if (session === null) {
      return null
    }

    if (Date.now() < session.expiresAt - REFRESH_LEEWAY_MS) {
      return session.accessToken
    }

    return (await refresh())?.accessToken ?? null
  }

  function send(request: Request, accessToken: string): Promise<Response> {
    const attempt = request.clone()
    attempt.headers.set('Authorization', `Bearer ${accessToken}`)

    return globalThis.fetch(attempt)
  }

  return {
    async login(loginOptions = {}) {
      const as = await discover()
      const url = endpoint(as, 'authorization_endpoint')
      const pending: PendingLogin = {
        codeVerifier: oauth.generateRandomCodeVerifier(),
        state: loginOptions.state ?? oauth.generateRandomState(),
        nonce: oauth.generateRandomNonce(),
      }

      url.searchParams.set('response_type', 'code')
      url.searchParams.set('client_id', options.clientId)
      url.searchParams.set('redirect_uri', options.redirectUri)
      url.searchParams.set('scope', scope)
      url.searchParams.set('state', pending.state)
      url.searchParams.set('nonce', pending.nonce)
      url.searchParams.set('code_challenge', await oauth.calculatePKCECodeChallenge(pending.codeVerifier))
      url.searchParams.set('code_challenge_method', 'S256')

      if (loginOptions.prompt !== undefined) {
        url.searchParams.set('prompt', loginOptions.prompt)
      }

      sessionStorage.setItem(pendingLoginKey, JSON.stringify(pending))
      location.assign(url.href)
    },

    async handleRedirectCallback(url = location.href) {
      const callback = new URL(url)
      const pending = takePendingLogin()

      if (pending === null || callback.searchParams.get('state') !== pending.state) {
        throw new AuthosError('state_mismatch', 'The sign-in response does not match a sign-in started here.')
      }

      const as = await discover()
      let parameters: URLSearchParams

      try {
        parameters = oauth.validateAuthResponse(as, client, callback, pending.state)
      } catch (error) {
        if (error instanceof oauth.AuthorizationResponseError && error.error === 'login_required') {
          throw new AuthosError('login_required', 'The user is not signed in to AuthOS.', { cause: error })
        }

        throw error
      }

      const response = await oauth.authorizationCodeGrantRequest(
        as,
        client,
        clientAuth,
        parameters,
        options.redirectUri,
        pending.codeVerifier,
        http,
      )
      const tokens = await processTokens(as, response, () =>
        oauth.processAuthorizationCodeResponse(as, client, response, { expectedNonce: pending.nonce, requireIdToken: true }),
      )
      const session = toSession(tokens, null)
      storage.set(session)

      return session
    },

    getSession: () => storage.get(),

    getAccessToken,

    async fetch(input, init) {
      const request = new Request(input, init)

      if (!tokenOrigins.has(new URL(request.url).origin)) {
        throw new AuthosError('origin_not_allowed', `The access token is only sent to ${[...tokenOrigins].join(', ')}.`)
      }

      const accessToken = await getAccessToken()

      if (accessToken === null) {
        throw new AuthosError('login_required', 'Sign in before calling the API.')
      }

      const response = await send(request, accessToken)

      if (response.status !== 401) {
        return response
      }

      const refreshed = await refresh()

      return refreshed === null ? response : send(request, refreshed.accessToken)
    },

    async logout() {
      const session = storage.get()
      generation++
      refreshing = null
      storage.clear()

      const url = endpoint(await discover(), 'end_session_endpoint')

      if (session !== null) {
        url.searchParams.set('id_token_hint', session.idToken)
      }

      url.searchParams.set('client_id', options.clientId)

      if (options.postLogoutRedirectUri !== undefined) {
        url.searchParams.set('post_logout_redirect_uri', options.postLogoutRedirectUri)
      }

      location.assign(url.href)
    },
  }
}
