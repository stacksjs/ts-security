import { describe, expect, it } from 'bun:test'
import {
  createCsrfToken,
  createTotpUri,
  generateHotp,
  generateTotp,
  generateTotpSecret,
  signWebhook,
  verifyCsrfToken,
  verifyTotp,
  verifyWebhook,
} from '../src/auth'

describe('RFC 4226 HOTP & RFC 6238 TOTP', () => {
  // Official RFC 6238 Appendix B test vectors
  const rfcSecretSha1 = new TextEncoder().encode('12345678901234567890')
  const rfcSecretSha256 = new TextEncoder().encode('12345678901234567890123456789012')
  const rfcSecretSha512 = new TextEncoder().encode('1234567890123456789012345678901234567890123456789012345678901234')

  it('matches official RFC 6238 Appendix B TOTP test vectors (SHA-1, SHA-256, SHA-512)', async () => {
    expect(await generateTotp(rfcSecretSha1, { algorithm: 'SHA-1', digits: 8, timestampMs: 59_000 })).toBe('94287082')
    expect(await generateTotp(rfcSecretSha256, { algorithm: 'SHA-256', digits: 8, timestampMs: 59_000 })).toBe('46119246')
    expect(await generateTotp(rfcSecretSha512, { algorithm: 'SHA-512', digits: 8, timestampMs: 59_000 })).toBe('90693936')
    expect(await generateTotp(rfcSecretSha256, { algorithm: 'SHA-256', digits: 8, timestampMs: 1_111_111_109_000 })).toBe('68084774')
  })

  it('matches RFC 4226 HOTP test vectors', async () => {
    expect(await generateHotp(rfcSecretSha1, 0)).toBe('755224')
    expect(await generateHotp(rfcSecretSha1, 1)).toBe('287082')
    expect(await generateHotp(rfcSecretSha1, 2)).toBe('359152')
  })

  it('generates Base32 secrets, verifies within clock window, and builds otpauth URIs', async () => {
    const secret = generateTotpSecret(20)
    const code = await generateTotp(secret, { timestampMs: 1_700_000_000_000 })
    expect(code.length).toBe(6)

    const ok = await verifyTotp(code, secret, { timestampMs: 1_700_000_030_000, window: 1 })
    expect(ok.valid).toBe(true)
    expect(ok.delta).toBe(-1)

    const expired = await verifyTotp(code, secret, { timestampMs: 1_700_000_120_000, window: 1 })
    expect(expired.valid).toBe(false)

    const uri = createTotpUri({ secret, issuer: 'Stacks', accountName: 'chris@stacksjs.org', algorithm: 'SHA-256' })
    expect(uri).toContain('otpauth://totp/Stacks:chris%40stacksjs.org?')
    expect(uri).toContain('algorithm=SHA256')
  })
})

describe('Replay-protected signed webhooks', () => {
  it('signs and verifies webhook payloads with HMAC-SHA-384 and rejects replay/tampering', () => {
    const secret = 'whsec_test_secret_key'
    const body = JSON.stringify({ event: 'invoice.paid', amount: 4200 })
    const header = signWebhook(body, secret, { algorithm: 'sha384', timestampSeconds: 1_700_000_000 })

    expect(verifyWebhook(body, header, secret, { algorithm: 'sha384', nowSeconds: 1_700_000_100 })).toBe(true)
    // Tampered payload rejected
    expect(verifyWebhook(`${body} `, header, secret, { algorithm: 'sha384', nowSeconds: 1_700_000_100 })).toBe(false)
    // Stale replay (> 300s) rejected
    expect(verifyWebhook(body, header, secret, { algorithm: 'sha384', nowSeconds: 1_700_000_500 })).toBe(false)
    // Wrong secret rejected
    expect(verifyWebhook(body, header, 'wrong_secret', { algorithm: 'sha384', nowSeconds: 1_700_000_100 })).toBe(false)
  })
})

describe('Stateless session-bound CSRF tokens', () => {
  it('creates unique session-bound tokens and verifies in constant time', () => {
    const secret = 'csrf-master-secret'
    const t1 = createCsrfToken('sess-123', secret, 'sha384')
    const t2 = createCsrfToken('sess-123', secret, 'sha384')
    expect(t1).not.toBe(t2)

    expect(verifyCsrfToken(t1, 'sess-123', secret, 'sha384')).toBe(true)
    expect(verifyCsrfToken(t1, 'sess-other', secret, 'sha384')).toBe(false)
    expect(verifyCsrfToken(t1, 'sess-123', 'wrong-secret', 'sha384')).toBe(false)
    expect(verifyCsrfToken('malformed', 'sess-123', secret, 'sha384')).toBe(false)
  })
})
