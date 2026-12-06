import { describe, expect, it } from 'bun:test'
import {
  generateApiKey,
  hashApiKey,
  isValidApiKeyFormat,
  redactSecret,
  verifyApiKey,
} from '../src/apikey'

describe('Structured Prefixed API Keys & Secret Redaction', () => {
  it('generates prefixed base62 keys with valid CRC-32 checksum and SHA-384 hash', () => {
    const generated = generateApiKey({ prefix: 'sk_live', pepper: 'server-pepper' })
    expect(generated.key.startsWith('sk_live_')).toBe(true)
    expect(generated.prefix).toBe('sk_live')
    expect(generated.displayHint).toBe(`sk_live_****${generated.key.slice(-4)}`)
    expect(generated.hash.length).toBe(96) // SHA-384 hex

    expect(isValidApiKeyFormat(generated.key)).toBe(true)
    expect(isValidApiKeyFormat(generated.key, 'sk_live')).toBe(true)
    expect(isValidApiKeyFormat(generated.key, 'sk_test')).toBe(false)

    expect(verifyApiKey(generated.key, generated.hash, 'server-pepper')).toBe(true)
    expect(verifyApiKey(generated.key, generated.hash, 'wrong-pepper')).toBe(false)
    expect(verifyApiKey(generated.key, hashApiKey(generated.key))).toBe(true)
  })

  it('detects single-character typos via embedded checksum and validates prefix rules', () => {
    const { key } = generateApiKey({ prefix: 'pat' })
    const flippedLast = key.slice(0, -1) + (key.endsWith('0') ? '1' : '0')
    expect(isValidApiKeyFormat(flippedLast)).toBe(false)
    expect(isValidApiKeyFormat('not-an-api-key')).toBe(false)

    expect(() => generateApiKey({ prefix: '1bad' })).toThrow()
    expect(() => generateApiKey({ prefix: 'bad_' })).toThrow()
    expect(() => generateApiKey({ prefix: 'sk_live', bodyLength: 8 })).toThrow(RangeError)
  })

  it('safely redacts secrets of varying lengths', () => {
    expect(redactSecret('short')).toBe('****')
    expect(redactSecret('sk_live_1234567890abcdef')).toBe('sk_l****cdef')
    expect(redactSecret('sk_live_1234567890abcdef', 0, 4)).toBe('****cdef')
  })
})
