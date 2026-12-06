import { describe, expect, it } from 'bun:test'
import { decode } from '../src/pem'

describe('PEM parser security hardening', () => {
  it('handles large malformed inputs in linear time without ReDoS backtracking', () => {
    const malicious = `-----BEGIN CERTIFICATE-----\n${'A: B\n'.repeat(10000)}`
    const start = performance.now()
    expect(() => decode(malicious)).toThrow('Invalid PEM formatted message')
    const elapsedMs = performance.now() - start
    expect(elapsedMs).toBeLessThan(100)
  })

  it('rejects non-base64 characters (including colons) inside PEM body', () => {
    const withColon = '-----BEGIN TEST-----\r\nSGVs:bG8=\r\n-----END TEST-----\r\n'
    expect(() => decode(withColon)).toThrow('Invalid PEM formatted message')

    const emptyBody = '-----BEGIN TEST-----\r\n   \r\n-----END TEST-----\r\n'
    expect(() => decode(emptyBody)).toThrow('Invalid PEM formatted message')
  })
})
