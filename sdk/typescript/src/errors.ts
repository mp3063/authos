export type AuthosErrorCode = 'state_mismatch' | 'login_required' | 'invalid_id_token' | 'discovery_failed' | 'origin_not_allowed'

export class AuthosError extends Error {
  readonly code: AuthosErrorCode

  constructor(code: AuthosErrorCode, message: string, options?: { cause?: unknown }) {
    super(message, options)
    this.name = 'AuthosError'
    this.code = code
  }
}
