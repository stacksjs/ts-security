import { describe, expect, it } from 'bun:test'
import { createBuffer, decode64, decodeUtf8, encode64, encodeUtf8, getBytesSync, hexToBytes, prng_aes, random, spawnPrng, timingSafeEqual } from '../src'

describe('ByteStringBuffer.fillWithByte', () => {
  it('appends exact fill bytes without duplicating existing buffer contents', () => {
    const buf = createBuffer('ABCD')
    buf.fillWithByte(0x04, 4)
    expect(buf.length()).toBe(8)
    expect(buf.toHex()).toBe('4142434404040404')
  })

  it('handles non-power-of-two fill counts and zero count', () => {
    const buf = createBuffer('hi')
    buf.fillWithByte(0x00, 0)
    expect(buf.bytes()).toBe('hi')

    buf.fillWithByte(0xFF, 13)
    expect(buf.length()).toBe(15)
    expect(buf.toHex()).toBe(`6869${'ff'.repeat(13)}`)
  })
})

describe('CSPRNG (random / spawnPrng)', () => {
  it('returns the exact requested number of bytes for various lengths', () => {
    for (const len of [0, 1, 7, 12, 16, 17, 32, 33, 64, 1000]) {
      const bytes = getBytesSync(len)
      expect(bytes.length).toBe(len)
    }
  })

  it('chunks large random requests above 65536 bytes', () => {
    const bytes = getBytesSync(70000)
    expect(bytes.length).toBe(70000)
  })

  it('produces distinct non-deterministic output across calls and instances', () => {
    const a = getBytesSync(32)
    const b = getBytesSync(32)
    const c = spawnPrng().getBytesSync(32)
    const d = spawnPrng().getBytesSync(32)
    expect(a).not.toBe(b)
    expect(c).not.toBe(d)
    expect(a).not.toBe(c)
  })

  it('supports callback form of getBytes', () => {
    let received = ''
    random.getBytes(24, (err, bytes) => {
      expect(err).toBeNull()
      received = bytes
    })
    expect(received.length).toBe(24)
  })

  it('propagates 128-bit counter carry in prng_aes.increment', () => {
    const seed = [0, 0, 0, 0xFFFFFFFF]
    prng_aes.increment(seed)
    expect(seed).toEqual([0, 0, 1, 0])

    const seed2 = [0, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF]
    prng_aes.increment(seed2)
    expect(seed2).toEqual([1, 0, 0, 0])
  })
})

describe('timingSafeEqual', () => {
  it('returns true for identical strings and Uint8Arrays', () => {
    expect(timingSafeEqual('secret-tag', 'secret-tag')).toBe(true)
    expect(timingSafeEqual(new Uint8Array([1, 2, 3, 4]), new Uint8Array([1, 2, 3, 4]))).toBe(true)
    expect(timingSafeEqual('', '')).toBe(true)
  })

  it('returns false for different values or lengths', () => {
    expect(timingSafeEqual('secret-tag', 'secret-tah')).toBe(false)
    expect(timingSafeEqual('short', 'longer')).toBe(false)
    expect(timingSafeEqual(new Uint8Array([1, 2, 3]), new Uint8Array([1, 2, 4]))).toBe(false)
    expect(timingSafeEqual(new Uint8Array([1, 2]), new Uint8Array([1, 2, 3]))).toBe(false)
  })
})

describe('UTF-8 encoding / decoding (TextEncoder / TextDecoder)', () => {
  it('round-trips ASCII, multi-byte Unicode, CJK, and 4-byte emoji via encodeUtf8/decodeUtf8 and putString', () => {
    const samples = [
      '',
      'hello world',
      'café naïve résumé',
      '日本語テスト',
      'post-quantum 🔐🛡️🚀',
    ]

    for (const s of samples) {
      const encoded = encodeUtf8(s)
      expect(decodeUtf8(encoded)).toBe(s)

      const buf = createBuffer()
      buf.putString(s)
      expect(buf.bytes()).toBe(encoded)
      expect(decodeUtf8(buf.bytes())).toBe(s)
    }
  })

  it('throws on invalid UTF-8 byte sequences in decodeUtf8', () => {
    expect(() => decodeUtf8('\xFF\xFE')).toThrow()
    expect(() => decodeUtf8('\xC3\x28')).toThrow()
  })
})

describe('hexToBytes & decode64 input hardening', () => {
  it('rejects non-hex characters in hexToBytes instead of emitting NUL bytes', () => {
    expect(hexToBytes('48656c6c6f')).toBe('Hello')
    expect(hexToBytes('')).toBe('')
    expect(() => hexToBytes('zzzz')).toThrow('Invalid hexadecimal string')
    expect(() => hexToBytes('48 65')).toThrow('Invalid hexadecimal string')
  })

  it('handles unpadded base64 cleanly and rejects truncated 1-char tail groups in decode64', () => {
    expect(decode64(encode64('hello!'))).toBe('hello!')
    expect(decode64('SGVsbG8')).toBe('Hello') // unpadded valid base64
    expect(() => decode64('A')).toThrow('Invalid base64 string length')
    expect(() => decode64('SGVsb')).toThrow('Invalid base64 string length')
  })
})
