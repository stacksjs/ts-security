import { describe, expect, it } from 'bun:test'
import {
  parseCookies,
  sealSession,
  serializeSecureCookie,
  unsealSession,
} from '../src/session'

describe('Authenticated Encrypted Sessions & Secure Cookies', () => {
  const secretV1 = '0123456789abcdef0123456789abcdef'
  const secretV2 = 'fedcba9876543210fedcba9876543210'

  it('seals and unseals encrypted sessions with key rotation and purpose AAD isolation', async () => {
    const sealed = await sealSession(
      { userId: 'usr_42', role: 'admin' },
      secretV1,
      { ttlSeconds: 600, purpose: 'auth-session' },
    )

    expect(sealed.startsWith('s1.')).toBe(true)
    expect(sealed).not.toContain('usr_42') // Payload is encrypted, not plaintext base64

    // Seamless key rotation: new secret first, old secret fallback
    const unsealed = await unsealSession<{ userId: string, role: string }>(
      sealed,
      [secretV2, secretV1],
      { purpose: 'auth-session' },
    )
    expect(unsealed.data).toEqual({ userId: 'usr_42', role: 'admin' })

    // Cross-purpose replay must fail AAD check
    await expect(
      unsealSession(sealed, [secretV2, secretV1], { purpose: 'password-reset' }),
    ).rejects.toThrow()

    // Expired session must fail
    await expect(
      unsealSession(sealed, secretV1, { purpose: 'auth-session', nowSeconds: unsealed.exp + 10 }),
    ).rejects.toThrow(/expired/)
  })

  it('serializes RFC 6265bis hardened cookies and enforces __Host- / __Secure- invariants', () => {
    const header = serializeSecureCookie('__Host-session', 's1.abc123', { maxAge: 3600 })
    expect(header).toBe('__Host-session=s1.abc123; Path=/; Max-Age=3600; HttpOnly; Secure; SameSite=Lax')

    expect(() => serializeSecureCookie('__Host-session', 'val', { domain: 'example.com' })).toThrow()
    expect(() => serializeSecureCookie('__Host-session', 'val', { path: '/admin' })).toThrow()
    expect(() => serializeSecureCookie('__Secure-sid', 'val', { secure: false })).toThrow()
    expect(() => serializeSecureCookie('sid', 'val', { sameSite: 'None', secure: false })).toThrow()
    expect(() => serializeSecureCookie('sid', 'bad;value')).toThrow()
  })

  it('parses Cookie headers safely without prototype pollution', () => {
    const cookies = parseCookies('__Host-session=abc123; theme=dark; __proto__=polluted')
    expect(cookies['__Host-session']).toBe('abc123')
    expect(cookies.theme).toBe('dark')
    expect(Object.prototype.hasOwnProperty.call(cookies, '__proto__')).toBe(false)
  })
})
