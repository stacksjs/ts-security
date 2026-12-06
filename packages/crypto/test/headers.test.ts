import { describe, expect, it } from 'bun:test'
import {
  applySecurityHeaders,
  buildContentSecurityPolicy,
  createSecurityHeaders,
  generateCspNonce,
} from '../src/headers'

describe('HTTP Security Headers & CSP Nonce Builder', () => {
  it('generates >= 128-bit cryptographic CSP nonces and rejects weak lengths', () => {
    const n1 = generateCspNonce()
    const n2 = generateCspNonce(24)
    expect(Buffer.from(n1, 'base64').length).toBe(16)
    expect(Buffer.from(n2, 'base64').length).toBe(24)
    expect(n1).not.toBe(n2)
    expect(() => generateCspNonce(8)).toThrow()
  })

  it('produces hardened default security headers', () => {
    const headers = createSecurityHeaders()
    expect(headers['Strict-Transport-Security']).toBe('max-age=63072000; includeSubDomains; preload')
    expect(headers['X-Content-Type-Options']).toBe('nosniff')
    expect(headers['X-Frame-Options']).toBe('DENY')
    expect(headers['Referrer-Policy']).toBe('strict-origin-when-cross-origin')
    expect(headers['Cross-Origin-Opener-Policy']).toBe('same-origin')
    expect(headers['Cross-Origin-Resource-Policy']).toBe('same-origin')
    expect(headers['Permissions-Policy']).toContain('camera=()')
    expect(headers['Content-Security-Policy']).toContain("default-src 'self'")
    expect(headers['Content-Security-Policy']).toContain("object-src 'none'")
    expect(headers['Content-Security-Policy']).toContain("frame-ancestors 'none'")
  })

  it('attaches CSP nonces, strict-dynamic, and supports report-only mode', () => {
    const nonce = generateCspNonce()
    const headers = createSecurityHeaders({
      csp: {
        nonce,
        strictDynamic: true,
        reportOnly: true,
        directives: {
          'connect-src': ["'self'", 'https://api.example.com'],
        },
      },
    })

    const csp = headers['Content-Security-Policy-Report-Only']
    expect(csp).toBeDefined()
    expect(headers['Content-Security-Policy']).toBeUndefined()
    expect(csp).toContain(`'nonce-${nonce}'`)
    expect(csp).toContain("'strict-dynamic'")
    expect(csp).toContain('connect-src \'self\' https://api.example.com')
  })

  it('blocks CRLF header injection and semicolon smuggling in CSP directives', () => {
    expect(() =>
      buildContentSecurityPolicy({
        directives: { 'img-src': ["'self'\r\nX-Injected: evil"] },
      }),
    ).toThrow()

    expect(() =>
      buildContentSecurityPolicy({
        directives: { 'img-src': ["'self'; script-src 'unsafe-inline'"] },
      }),
    ).toThrow()

    expect(() =>
      createSecurityHeaders({ referrerPolicy: 'no-referrer\nSet-Cookie: a=b' }),
    ).toThrow()
  })

  it('applies headers to Web Headers preserving existing values unless overwrite is true', () => {
    const h = new Headers({ 'X-Frame-Options': 'SAMEORIGIN' })
    applySecurityHeaders(h)
    expect(h.get('X-Frame-Options')).toBe('SAMEORIGIN')
    expect(h.get('X-Content-Type-Options')).toBe('nosniff')

    applySecurityHeaders(h, {}, true)
    expect(h.get('X-Frame-Options')).toBe('DENY')
  })
})
