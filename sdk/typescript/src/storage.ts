import type { IDToken } from 'oauth4webapi'

export type IdTokenClaims = IDToken

export interface Session {
  accessToken: string
  refreshToken: string | null
  idToken: string
  expiresAt: number
  claims: IdTokenClaims
}

export interface TokenStorage {
  get(): Session | null
  set(session: Session): void
  clear(): void
}

export function memoryStorage(): TokenStorage {
  let current: Session | null = null

  return {
    get: () => current,
    set: (session) => {
      current = session
    },
    clear: () => {
      current = null
    },
  }
}

export function sessionStorageAdapter(key = 'authos.session'): TokenStorage {
  return {
    get: () => {
      const stored = sessionStorage.getItem(key)

      if (stored === null) {
        return null
      }

      try {
        return JSON.parse(stored) as Session
      } catch {
        return null
      }
    },
    set: (session) => sessionStorage.setItem(key, JSON.stringify(session)),
    clear: () => sessionStorage.removeItem(key),
  }
}
