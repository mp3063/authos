import { describe, expect, it } from 'vitest'
import { createAuthosClient, memoryStorage } from '../src/index'
import { stubBrowser } from './browser'

const env = (globalThis as unknown as { process: { env: Record<string, string | undefined> } }).process.env
const issuer = env.AUTHOS_ISSUER ?? ''
const clientId = env.AUTHOS_CLIENT_ID ?? ''
const redirectUri = env.AUTHOS_REDIRECT_URI ?? 'http://localhost:5173/callback'
const refreshToken = env.AUTHOS_REFRESH_TOKEN
const subject = env.AUTHOS_SUB
const allowInsecureRequests = issuer.startsWith('http:')

describe.skipIf(issuer === '')('against a running AuthOS', () => {
  async function discovery(): Promise<Record<string, unknown>> {
    const response = await fetch(`${issuer}/.well-known/openid-configuration`)
    expect(response.status).toBe(200)

    return response.json()
  }

  it('publishes the metadata a public client needs', async () => {
    const metadata = await discovery()

    expect(metadata.issuer).toBe(issuer)
    expect(metadata.code_challenge_methods_supported).toContain('S256')
    expect(metadata.token_endpoint_auth_methods_supported).toContain('none')
    expect(metadata.end_session_endpoint).toEqual(expect.any(String))
  })

  it('publishes an RS256 signing key with a kid', async () => {
    const jwks = await (await fetch(String((await discovery()).jwks_uri))).json()

    expect(jwks.keys).toContainEqual(expect.objectContaining({ kty: 'RSA', kid: expect.any(String) }))
  })

  it('login sends the browser to the discovered authorize endpoint', async () => {
    const { location } = stubBrowser()
    const metadata = await discovery()

    await createAuthosClient({ issuer, clientId: clientId || 'e2e-client', redirectUri, allowInsecureRequests }).login()

    const url = new URL(String(location.assign.mock.calls[0]?.[0]))
    expect(`${url.origin}${url.pathname}`).toBe(metadata.authorization_endpoint)
    expect(url.searchParams.get('code_challenge_method')).toBe('S256')
  })

  it.skipIf(clientId === '' || refreshToken === undefined || subject === undefined)('refreshes a session with a real refresh token', async () => {
    const storage = memoryStorage()
    storage.set({
      accessToken: 'expired',
      refreshToken: refreshToken ?? null,
      idToken: '',
      expiresAt: 0,
      claims: { iss: issuer, aud: clientId, sub: subject ?? '', iat: 0, exp: 0 },
    })
    const authos = createAuthosClient({ issuer, clientId, redirectUri, storage, allowInsecureRequests })

    const accessToken = await authos.getAccessToken()

    expect(accessToken).toEqual(expect.any(String))
    expect(authos.getSession()?.claims).toMatchObject({ iss: issuer, aud: clientId, sub: subject })
    expect(authos.getSession()?.refreshToken).not.toBe(refreshToken)
  })
})
