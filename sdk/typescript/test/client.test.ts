import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import { AuthosError, createAuthosClient, memoryStorage, type AuthosClientOptions, type Session, type TokenStorage } from '../src/index'
import { FakeStorage, stubBrowser } from './browser'

const ISSUER = 'https://auth.example.com'
const CLIENT_ID = 'client-123'
const REDIRECT_URI = 'https://app.example.com/callback'
const POST_LOGOUT_REDIRECT_URI = 'https://app.example.com/signed-out'
const API_URL = 'https://api.example.com/me'

const discovery = {
  issuer: ISSUER,
  authorization_endpoint: `${ISSUER}/oauth/authorize`,
  token_endpoint: `${ISSUER}/oauth/token`,
  userinfo_endpoint: `${ISSUER}/oauth/userinfo`,
  jwks_uri: `${ISSUER}/.well-known/jwks.json`,
  end_session_endpoint: `${ISSUER}/oauth/logout`,
  response_types_supported: ['code'],
  code_challenge_methods_supported: ['S256'],
  token_endpoint_auth_methods_supported: ['client_secret_basic', 'client_secret_post', 'none'],
  id_token_signing_alg_values_supported: ['RS256'],
}

type Route = (request: { url: string; body: URLSearchParams; headers: Headers }) => Response | Promise<Response>

let signingKey: CryptoKey
let foreignKey: CryptoKey
let jwks: { keys: JsonWebKey[] }
let routes: Record<string, Route>
let requests: { url: string; text: string; body: URLSearchParams; headers: Headers }[]

function base64url(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

function encodeJson(value: unknown): string {
  return base64url(new TextEncoder().encode(JSON.stringify(value)))
}

async function generateRsaKey(): Promise<CryptoKeyPair> {
  return crypto.subtle.generateKey(
    { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
    true,
    ['sign', 'verify'],
  )
}

async function idToken(claims: Record<string, unknown> = {}, key: CryptoKey = signingKey, extraHeader: Record<string, unknown> = {}): Promise<string> {
  const now = Math.floor(Date.now() / 1000)
  const header = encodeJson({ alg: 'RS256', typ: 'JWT', kid: 'test-key', ...extraHeader })
  const payload = encodeJson({ iss: ISSUER, aud: CLIENT_ID, sub: 'user-1', iat: now, exp: now + 3600, ...claims })
  const signature = await crypto.subtle.sign('RSASSA-PKCS1-v1_5', key, new TextEncoder().encode(`${header}.${payload}`))

  return `${header}.${payload}.${base64url(new Uint8Array(signature))}`
}

async function tokenResponse(claims: Record<string, unknown> = {}, overrides: Record<string, unknown> = {}): Promise<Response> {
  return Response.json({
    access_token: 'access-1',
    token_type: 'Bearer',
    expires_in: 3600,
    refresh_token: 'refresh-1',
    id_token: await idToken(claims),
    ...overrides,
  })
}

async function existingSession(overrides: Partial<Session> = {}): Promise<Session> {
  const now = Math.floor(Date.now() / 1000)

  return {
    accessToken: 'access-old',
    refreshToken: 'refresh-old',
    idToken: await idToken({ nonce: 'n-0' }),
    expiresAt: Date.now() + 3_600_000,
    claims: { iss: ISSUER, aud: CLIENT_ID, sub: 'user-1', iat: now, exp: now + 3600 },
    ...overrides,
  }
}

function client(storage?: TokenStorage, overrides: Partial<AuthosClientOptions> = {}) {
  return createAuthosClient({
    issuer: ISSUER,
    clientId: CLIENT_ID,
    redirectUri: REDIRECT_URI,
    postLogoutRedirectUri: POST_LOGOUT_REDIRECT_URI,
    storage,
    ...overrides,
  })
}

async function loginAndReadAuthorizeUrl(authos: ReturnType<typeof client>, location: { assign: ReturnType<typeof vi.fn> }): Promise<URL> {
  await authos.login()

  return new URL(String(location.assign.mock.calls[0]?.[0]))
}

function tokenRequests() {
  return requests.filter((request) => request.url === discovery.token_endpoint)
}

beforeAll(async () => {
  const pair = await generateRsaKey()
  signingKey = pair.privateKey
  foreignKey = (await generateRsaKey()).privateKey
  const publicJwk = await crypto.subtle.exportKey('jwk', pair.publicKey)
  jwks = { keys: [{ ...publicJwk, kid: 'test-key', alg: 'RS256', use: 'sig' } as JsonWebKey] }
})

beforeEach(() => {
  requests = []
  routes = {
    [`${ISSUER}/.well-known/openid-configuration`]: () => Response.json(discovery),
    [discovery.jwks_uri]: () => Response.json(jwks),
  }

  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const request = input instanceof Request ? input : new Request(input, init)
      const url = request.url.split('?')[0] ?? ''
      const text = request.method === 'POST' ? await request.text() : ''
      const body = new URLSearchParams(text)
      requests.push({ url, text, body, headers: request.headers })
      const route = routes[url]

      return route ? route({ url, body, headers: request.headers }) : new Response('not found', { status: 404 })
    }),
  )
})

describe('createAuthosClient', () => {
  it('login builds an authorize URL with S256, state and nonce from discovery', async () => {
    const { location, sessionStorage } = stubBrowser()

    const url = await loginAndReadAuthorizeUrl(client(), location)

    expect(`${url.origin}${url.pathname}`).toBe(discovery.authorization_endpoint)
    expect(url.searchParams.get('response_type')).toBe('code')
    expect(url.searchParams.get('client_id')).toBe(CLIENT_ID)
    expect(url.searchParams.get('redirect_uri')).toBe(REDIRECT_URI)
    expect(url.searchParams.get('scope')).toBe('openid profile email')
    expect(url.searchParams.get('code_challenge_method')).toBe('S256')
    expect(url.searchParams.get('code_challenge')).toMatch(/^[A-Za-z0-9_-]{43}$/)
    expect(url.searchParams.get('state')).toBeTruthy()
    expect(url.searchParams.get('nonce')).toBeTruthy()
    const stored = Object.values(JSON.parse(sessionStorage.getItem(sessionStorage.key(0) ?? '') ?? '{}'))
    expect(stored).toContain(url.searchParams.get('state'))
    expect(stored).toContain(url.searchParams.get('nonce'))
  })

  it('handleRedirectCallback rejects a mismatched state', async () => {
    const { location } = stubBrowser()
    const authos = client()
    await loginAndReadAuthorizeUrl(authos, location)

    const callback = authos.handleRedirectCallback(`${REDIRECT_URI}?code=abc&state=forged`)

    await expect(callback).rejects.toMatchObject({ code: 'state_mismatch' })
    expect(tokenRequests()).toHaveLength(0)
    expect(authos.getSession()).toBeNull()
  })

  it('handleRedirectCallback rejects an id_token with the wrong nonce', async () => {
    const { location } = stubBrowser()
    const authos = client()
    const url = await loginAndReadAuthorizeUrl(authos, location)
    routes[discovery.token_endpoint] = () => tokenResponse({ nonce: 'someone-elses-nonce' })

    const callback = authos.handleRedirectCallback(`${REDIRECT_URI}?code=abc&state=${url.searchParams.get('state')}`)

    await expect(callback).rejects.toBeInstanceOf(AuthosError)
    await expect(callback).rejects.toMatchObject({ code: 'invalid_id_token' })
    expect(authos.getSession()).toBeNull()
  })

  it('handleRedirectCallback rejects an id_token signed by another key', async () => {
    const { location } = stubBrowser()
    const authos = client()
    const url = await loginAndReadAuthorizeUrl(authos, location)
    const nonce = url.searchParams.get('nonce')
    routes[discovery.token_endpoint] = async () => tokenResponse({}, { id_token: await idToken({ nonce }, foreignKey) })

    const callback = authos.handleRedirectCallback(`${REDIRECT_URI}?code=abc&state=${url.searchParams.get('state')}`)

    await expect(callback).rejects.toMatchObject({ code: 'invalid_id_token' })
    expect(authos.getSession()).toBeNull()
  })

  it('handleRedirectCallback stores the session', async () => {
    const { location, sessionStorage } = stubBrowser()
    const storage = memoryStorage()
    const authos = client(storage)
    const url = await loginAndReadAuthorizeUrl(authos, location)
    routes[discovery.token_endpoint] = () => tokenResponse({ nonce: url.searchParams.get('nonce') })

    const session = await authos.handleRedirectCallback(`${REDIRECT_URI}?code=abc&state=${url.searchParams.get('state')}`)

    const [exchange] = tokenRequests()
    expect(exchange?.body.get('grant_type')).toBe('authorization_code')
    expect(exchange?.body.get('code')).toBe('abc')
    expect(exchange?.body.get('client_id')).toBe(CLIENT_ID)
    expect(exchange?.body.get('redirect_uri')).toBe(REDIRECT_URI)
    const verifier = exchange?.body.get('code_verifier') ?? ''
    const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier)))
    expect(base64url(digest)).toBe(url.searchParams.get('code_challenge'))
    expect(exchange?.headers.get('authorization')).toBeNull()
    expect(session).toMatchObject({ accessToken: 'access-1', refreshToken: 'refresh-1', claims: { sub: 'user-1' } })
    expect(session.expiresAt).toBeGreaterThan(Date.now() + 3_500_000)
    expect(storage.get()).toEqual(session)
    expect(authos.getSession()).toEqual(session)
    expect(sessionStorage.length).toBe(0)
  })

  it('handleRedirectCallback rejects an id_token with a crit header', async () => {
    const { location } = stubBrowser()
    const authos = client()
    const url = await loginAndReadAuthorizeUrl(authos, location)
    const nonce = url.searchParams.get('nonce')
    routes[discovery.token_endpoint] = async () => tokenResponse({}, { id_token: await idToken({ nonce }, signingKey, { crit: ['exp'] }) })

    const callback = authos.handleRedirectCallback(`${REDIRECT_URI}?code=abc&state=${url.searchParams.get('state')}`)

    await expect(callback).rejects.toBeInstanceOf(AuthosError)
    await expect(callback).rejects.toMatchObject({ code: 'invalid_id_token' })
    expect(authos.getSession()).toBeNull()
  })

  it('handleRedirectCallback maps error=login_required', async () => {
    const { location } = stubBrowser()
    const authos = client()
    const url = await loginAndReadAuthorizeUrl(authos, location)

    const callback = authos.handleRedirectCallback(`${REDIRECT_URI}?error=login_required&state=${url.searchParams.get('state')}`)

    await expect(callback).rejects.toMatchObject({ name: 'AuthosError', code: 'login_required' })
  })

  it('handleRedirectCallback passes access_denied through and removes the pending login', async () => {
    const { location, sessionStorage } = stubBrowser()
    const authos = client()
    const url = await loginAndReadAuthorizeUrl(authos, location)
    const callbackUrl = `${REDIRECT_URI}?error=access_denied&state=${url.searchParams.get('state')}`

    const denied = authos.handleRedirectCallback(callbackUrl)

    await expect(denied).rejects.not.toBeInstanceOf(AuthosError)
    await expect(denied).rejects.toMatchObject({ error: 'access_denied' })
    expect(sessionStorage.length).toBe(0)
    await expect(authos.handleRedirectCallback(callbackUrl)).rejects.toMatchObject({ code: 'state_mismatch' })
  })

  it('fetch without a session throws login_required', async () => {
    stubBrowser()

    await expect(client().fetch(`${ISSUER}/api/me`)).rejects.toMatchObject({ code: 'login_required' })
    expect(requests).toHaveLength(0)
  })

  it.each([
    ['a network error', () => Promise.reject(new TypeError('offline'))],
    ['another issuer', () => Response.json({ ...discovery, issuer: 'https://evil.example.com' })],
    ['no authorization_endpoint', () => Response.json({ ...discovery, authorization_endpoint: undefined })],
  ])('login throws discovery_failed on %s', async (_case, route) => {
    const { location } = stubBrowser()
    routes[`${ISSUER}/.well-known/openid-configuration`] = route

    await expect(client().login()).rejects.toMatchObject({ name: 'AuthosError', code: 'discovery_failed' })
    expect(location.assign).not.toHaveBeenCalled()
  })

  it('getAccessToken refreshes once for concurrent callers', async () => {
    const storage = memoryStorage()
    storage.set(await existingSession({ expiresAt: Date.now() + 10_000 }))
    const authos = client(storage)
    routes[discovery.token_endpoint] = () => tokenResponse({}, { access_token: 'access-2', refresh_token: 'refresh-2' })

    const tokens = await Promise.all([authos.getAccessToken(), authos.getAccessToken()])

    expect(tokens).toEqual(['access-2', 'access-2'])
    expect(tokenRequests()).toHaveLength(1)
    expect(tokenRequests()[0]?.body.get('grant_type')).toBe('refresh_token')
    expect(tokenRequests()[0]?.body.get('refresh_token')).toBe('refresh-old')
    expect(storage.get()).toMatchObject({ accessToken: 'access-2', refreshToken: 'refresh-2' })
    expect(await authos.getAccessToken()).toBe('access-2')
    expect(tokenRequests()).toHaveLength(1)
  })

  it('getAccessToken clears the session on invalid_grant', async () => {
    const storage = memoryStorage()
    storage.set(await existingSession({ expiresAt: Date.now() - 1 }))
    const authos = client(storage)
    routes[discovery.token_endpoint] = () => Response.json({ error: 'invalid_grant' }, { status: 400 })

    const token = await authos.getAccessToken()

    expect(token).toBeNull()
    expect(storage.get()).toBeNull()
  })

  it('getAccessToken keeps the session on a network error', async () => {
    const storage = memoryStorage()
    const session = await existingSession({ expiresAt: Date.now() - 1 })
    storage.set(session)
    const authos = client(storage)
    routes[discovery.token_endpoint] = () => {
      throw new TypeError('Failed to fetch')
    }

    await expect(authos.getAccessToken()).rejects.toThrow('Failed to fetch')

    expect(storage.get()).toEqual(session)
  })

  it('fetch retries once after a 401', async () => {
    const storage = memoryStorage()
    storage.set(await existingSession())
    const authos = client(storage, { apiOrigins: ['https://api.example.com'] })
    routes[discovery.token_endpoint] = () => tokenResponse({}, { access_token: 'access-2' })
    routes[API_URL] = ({ headers }) =>
      headers.get('authorization') === 'Bearer access-2' ? Response.json({ ok: true }) : new Response(null, { status: 401 })

    const response = await authos.fetch(API_URL, { method: 'POST', body: 'payload' })

    expect(response.status).toBe(200)
    const apiCalls = requests.filter((request) => request.url === API_URL)
    expect(apiCalls.map((call) => call.headers.get('authorization'))).toEqual(['Bearer access-old', 'Bearer access-2'])
    expect(apiCalls.map((call) => call.text)).toEqual(['payload', 'payload'])
    expect(tokenRequests()).toHaveLength(1)
  })

  it('logout during a refresh does not restore the session', async () => {
    stubBrowser()
    const storage = memoryStorage()
    storage.set(await existingSession({ expiresAt: Date.now() - 1 }))
    const authos = client(storage)
    let release: () => void = () => {}
    routes[discovery.token_endpoint] = () =>
      new Promise<Response>((resolve) => {
        release = () => void tokenResponse({}, { access_token: 'access-2' }).then(resolve)
      })

    const pending = authos.getAccessToken()
    await vi.waitFor(() => expect(tokenRequests()).toHaveLength(1))
    await authos.logout()
    release()

    expect(await pending).toBeNull()
    expect(storage.get()).toBeNull()
  })

  it('a refresh another tab already rotated returns the stored session', async () => {
    const storage = memoryStorage()
    storage.set(await existingSession({ expiresAt: Date.now() - 1 }))
    const authos = client(storage)
    let release: () => void = () => {}
    routes[discovery.token_endpoint] = () =>
      new Promise<Response>((resolve) => {
        release = () => resolve(Response.json({ error: 'invalid_grant' }, { status: 400 }))
      })

    const pending = authos.getAccessToken()
    await vi.waitFor(() => expect(tokenRequests()).toHaveLength(1))
    const rotated = await existingSession({ accessToken: 'access-other-tab', refreshToken: 'refresh-other-tab' })
    storage.set(rotated)
    release()

    expect(await pending).toBe('access-other-tab')
    expect(storage.get()).toEqual(rotated)
  })

  it('a refresh from before logout leaves a newer session alone', async () => {
    stubBrowser()
    const storage = memoryStorage()
    storage.set(await existingSession({ expiresAt: Date.now() - 1 }))
    const authos = client(storage)
    const releases: Array<() => void> = []
    routes[discovery.token_endpoint] = () =>
      new Promise<Response>((resolve) => {
        releases.push(() => resolve(Response.json({ error: 'invalid_grant' }, { status: 400 })))
      })

    const stale = authos.getAccessToken()
    await vi.waitFor(() => expect(tokenRequests()).toHaveLength(1))
    await authos.logout()
    const newer = await existingSession({ accessToken: 'access-new', refreshToken: 'refresh-new', expiresAt: Date.now() - 1 })
    storage.set(newer)
    const current = authos.getAccessToken()
    await vi.waitFor(() => expect(tokenRequests()).toHaveLength(2))
    releases[0]?.()
    await stale

    expect(storage.get()).toEqual(newer)
    void authos.getAccessToken()
    await new Promise((resolve) => setTimeout(resolve, 10))
    expect(tokenRequests()).toHaveLength(2)
    releases[1]?.()
    expect(await current).toBeNull()
  })

  it('fetch refuses a foreign origin', async () => {
    const storage = memoryStorage()
    storage.set(await existingSession())

    await expect(client(storage).fetch('https://evil.example.com/steal')).rejects.toMatchObject({ code: 'origin_not_allowed' })

    expect(requests.some((request) => request.url.startsWith('https://evil.example.com'))).toBe(false)
  })

  it('fetch attaches the token to the issuer origin', async () => {
    const storage = memoryStorage()
    storage.set(await existingSession())
    routes[`${ISSUER}/api/v1/profile`] = ({ headers }) => Response.json({ authorization: headers.get('authorization') })

    const response = await client(storage).fetch(`${ISSUER}/api/v1/profile`)

    expect(await response.json()).toEqual({ authorization: 'Bearer access-old' })
  })

  it('fetch attaches the token to a configured api origin', async () => {
    const storage = memoryStorage()
    storage.set(await existingSession())
    routes[API_URL] = ({ headers }) => Response.json({ authorization: headers.get('authorization') })

    const response = await client(storage, { apiOrigins: ['https://api.example.com'] }).fetch(API_URL)

    expect(await response.json()).toEqual({ authorization: 'Bearer access-old' })
  })

  it('logout navigates to end_session_endpoint with id_token_hint', async () => {
    const { location } = stubBrowser()
    const storage = memoryStorage()
    const session = await existingSession()
    storage.set(session)

    await client(storage).logout()

    expect(storage.get()).toBeNull()
    expect(location.assign).toHaveBeenCalledOnce()
    const url = new URL(String(location.assign.mock.calls[0]?.[0]))
    expect(`${url.origin}${url.pathname}`).toBe(discovery.end_session_endpoint)
    expect(url.searchParams.get('id_token_hint')).toBe(session.idToken)
    expect(url.searchParams.get('client_id')).toBe(CLIENT_ID)
    expect(url.searchParams.get('post_logout_redirect_uri')).toBe(POST_LOGOUT_REDIRECT_URI)
  })

  it.each([
    ['discovery fails', () => new Response('unavailable', { status: 503 })],
    ['discovery has no end_session_endpoint', () => Response.json({ ...discovery, end_session_endpoint: undefined })],
  ])('logout clears the session and rejects when %s', async (_case, discoveryRoute) => {
    const { location } = stubBrowser()
    const storage = memoryStorage()
    storage.set(await existingSession())
    routes[`${ISSUER}/.well-known/openid-configuration`] = discoveryRoute

    await expect(client(storage).logout()).rejects.toMatchObject({ code: 'discovery_failed' })

    expect(storage.get()).toBeNull()
    expect(location.assign).not.toHaveBeenCalled()
  })

  it('getAccessToken rejects a refreshed id_token for a different user', async () => {
    const storage = memoryStorage()
    storage.set(await existingSession({ expiresAt: Date.now() - 1 }))
    const authos = client(storage)
    routes[discovery.token_endpoint] = () => tokenResponse({ sub: 'user-2' }, { access_token: 'access-2' })

    await expect(authos.getAccessToken()).rejects.toMatchObject({ code: 'invalid_id_token' })

    expect(storage.get()).toBeNull()
  })

  it('refuses an http issuer unless insecure requests are allowed', async () => {
    const { location } = stubBrowser()
    const httpIssuer = 'http://auth.example.test'
    routes[`${httpIssuer}/.well-known/openid-configuration`] = () =>
      Response.json({ ...discovery, issuer: httpIssuer, authorization_endpoint: `${httpIssuer}/oauth/authorize` })

    await expect(client(undefined, { issuer: httpIssuer }).login()).rejects.toMatchObject({ code: 'discovery_failed' })
    expect(requests).toHaveLength(0)

    await client(undefined, { issuer: httpIssuer, allowInsecureRequests: true }).login()
    expect(String(location.assign.mock.calls[0]?.[0])).toMatch(/^http:\/\/auth\.example\.test\/oauth\/authorize\?/)
  })

  it('default storage is memory, not localStorage', async () => {
    const { location, sessionStorage } = stubBrowser()
    const localStorage = new FakeStorage()
    const setItem = vi.spyOn(localStorage, 'setItem')
    vi.stubGlobal('localStorage', localStorage)
    const authos = client()
    const url = await loginAndReadAuthorizeUrl(authos, location)
    routes[discovery.token_endpoint] = () => tokenResponse({ nonce: url.searchParams.get('nonce') })

    await authos.handleRedirectCallback(`${REDIRECT_URI}?code=abc&state=${url.searchParams.get('state')}`)

    expect(authos.getSession()?.accessToken).toBe('access-1')
    expect(setItem).not.toHaveBeenCalled()
    expect(localStorage.length).toBe(0)
    expect(sessionStorage.length).toBe(0)
  })
})
