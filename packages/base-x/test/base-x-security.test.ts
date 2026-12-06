import { describe, expect, it } from 'bun:test'
import { base, base58, base64urlDecode, base64urlEncode } from '../src'

describe('base-x security hardening & base64url', () => {
  it('rejects non-ASCII Unicode characters instead of silently decoding as zeros', () => {
    expect(() => base58.decode('abc€def')).toThrow('Non-base58 character')
    expect(() => base58.decode('\u0100')).toThrow('Non-base58 character')
    expect(() => base58.decode('😀')).toThrow('Non-base58 character')
  })

  it('rejects too-short and non-ASCII alphabets', () => {
    expect(() => base('')).toThrow('Alphabet too short')
    expect(() => base('a')).toThrow('Alphabet too short')
    expect(() => base('ab€')).toThrow('single-byte')
  })

  it('round-trips RFC 4648 Section 5 base64url without padding and rejects malformed inputs', () => {
    const sample = new Uint8Array([0xFB, 0xEF, 0xFF, 0x00, 0x01, 0x02])
    const encoded = base64urlEncode(sample)
    expect(encoded).not.toContain('+')
    expect(encoded).not.toContain('/')
    expect(encoded).not.toContain('=')
    expect(base64urlDecode(encoded)).toEqual(sample)

    expect(base64urlEncode('')).toBe('')
    expect(base64urlDecode('')).toEqual(new Uint8Array(0))
    expect(new TextDecoder().decode(base64urlDecode(base64urlEncode('post-quantum')))).toBe('post-quantum')

    expect(() => base64urlDecode('abc+def')).toThrow('Invalid base64url')
    expect(() => base64urlDecode('abc=')).toThrow('Invalid base64url')
    expect(() => base64urlDecode('a')).toThrow('Invalid base64url')
  })
})
