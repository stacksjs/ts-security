import { describe, expect, it } from 'bun:test'
import { createBuffer, hexToBytes } from 'ts-security-utils'
import { _expandKey, _updateBlock, aes, createCipher, createDecipher } from '../src'

describe('AES FIPS-197 block vectors', () => {
  it('encrypts and decrypts a 128-bit block (FIPS-197 Appendix C.1)', () => {
    const key = [0x00010203, 0x04050607, 0x08090A0B, 0x0C0D0E0F]
    const plaintext = [0x00112233, 0x44556677, 0x8899AABB, 0xCCDDEEFF]

    const encOut: number[] = []
    _updateBlock(_expandKey(key, false), plaintext, encOut, false)
    const encBuf = createBuffer()
    for (const w of encOut) encBuf.putInt32(w)
    expect(encBuf.toHex()).toBe('69c4e0d86a7b0430d8cdb78070b4c55a')

    const decOut: number[] = []
    _updateBlock(_expandKey(key, true), encOut, decOut, true)
    const decBuf = createBuffer()
    for (const w of decOut) decBuf.putInt32(w)
    expect(decBuf.toHex()).toBe('00112233445566778899aabbccddeeff')
  })

  it('encrypts and decrypts a 192-bit block (FIPS-197 Appendix C.2)', () => {
    const key = [0x00010203, 0x04050607, 0x08090A0B, 0x0C0D0E0F, 0x10111213, 0x14151617]
    const plaintext = [0x00112233, 0x44556677, 0x8899AABB, 0xCCDDEEFF]

    const encOut: number[] = []
    _updateBlock(_expandKey(key, false), plaintext, encOut, false)
    const encBuf = createBuffer()
    for (const w of encOut) encBuf.putInt32(w)
    expect(encBuf.toHex()).toBe('dda97ca4864cdfe06eaf70a0ec0d7191')

    const decOut: number[] = []
    _updateBlock(_expandKey(key, true), encOut, decOut, true)
    const decBuf = createBuffer()
    for (const w of decOut) decBuf.putInt32(w)
    expect(decBuf.toHex()).toBe('00112233445566778899aabbccddeeff')
  })

  it('encrypts and decrypts a 256-bit block (FIPS-197 Appendix C.3)', () => {
    const key = [
      0x00010203,
      0x04050607,
      0x08090A0B,
      0x0C0D0E0F,
      0x10111213,
      0x14151617,
      0x18191A1B,
      0x1C1D1E1F,
    ]
    const plaintext = [0x00112233, 0x44556677, 0x8899AABB, 0xCCDDEEFF]

    const encOut: number[] = []
    _updateBlock(_expandKey(key, false), plaintext, encOut, false)
    const encBuf = createBuffer()
    for (const w of encOut) encBuf.putInt32(w)
    expect(encBuf.toHex()).toBe('8ea2b7ca516745bfeafc49904b496089')

    const decOut: number[] = []
    _updateBlock(_expandKey(key, true), encOut, decOut, true)
    const decBuf = createBuffer()
    for (const w of decOut) decBuf.putInt32(w)
    expect(decBuf.toHex()).toBe('00112233445566778899aabbccddeeff')
  })
})

describe('AES-GCM authenticated encryption (NIST SP 800-38D)', () => {
  it('matches NIST GCM Test Case 2 (AES-128, 16-byte plaintext, 12-byte IV)', () => {
    const key = hexToBytes('00000000000000000000000000000000')
    const iv = hexToBytes('000000000000000000000000')
    const pt = hexToBytes('00000000000000000000000000000000')

    const cipher = createCipher('AES-GCM', key)
    cipher.start({ iv })
    cipher.update(createBuffer(pt))
    expect(cipher.finish()).toBe(true)
    expect(cipher.output?.toHex()).toBe('0388dace60b6a392f328c2b971b2fe78')
    expect((cipher.mode as any).tag.toHex()).toBe('ab6e47d42cec13bdf53a67b21257bddf')
  })

  it('round-trips AES-256-GCM with non-block-aligned plaintext and AAD', () => {
    const key = crypto.getRandomValues(new Uint8Array(32))
    const iv = crypto.getRandomValues(new Uint8Array(12))
    const aad = 'header:v1'
    const message = 'Hello, post-quantum world!'

    const cipher = createCipher('AES-GCM', key)
    cipher.start({ iv, additionalData: aad })
    cipher.update(message)
    expect(cipher.finish()).toBe(true)

    const ct = cipher.output!.bytes()
    const tag = (cipher.mode as any).tag.bytes()

    const decipher = createDecipher('AES-GCM', key)
    decipher.start({ iv, additionalData: aad, tag })
    decipher.update(createBuffer(ct))
    expect(decipher.finish()).toBe(true)
    expect(decipher.output!.bytes()).toBe(message)
  })

  it('rejects tampered GCM tag and clears unauthenticated plaintext from output', () => {
    const key = crypto.getRandomValues(new Uint8Array(32))
    const iv = crypto.getRandomValues(new Uint8Array(12))

    const cipher = createCipher('AES-GCM', key)
    cipher.start({ iv })
    cipher.update('sensitive payload')
    cipher.finish()

    const ct = cipher.output!.bytes()
    const tag = (cipher.mode as any).tag.bytes()
    const badTag = String.fromCharCode(tag.charCodeAt(0) ^ 0x01) + tag.slice(1)

    const decipher = createDecipher('AES-GCM', key)
    decipher.start({ iv, tag: badTag })
    decipher.update(createBuffer(ct))
    expect(decipher.finish()).toBe(false)
    expect(decipher.output!.length()).toBe(0)
  })

  it('requires authentication tag when decrypting with AES-GCM', () => {
    const key = crypto.getRandomValues(new Uint8Array(32))
    const iv = crypto.getRandomValues(new Uint8Array(12))
    const decipher = createDecipher('AES-GCM', key)
    expect(() => decipher.start({ iv })).toThrow('Authentication tag is required')
  })

  it('correctly truncates 64-bit and 96-bit GCM tags and rejects invalid tag lengths', () => {
    const key = crypto.getRandomValues(new Uint8Array(32))
    const iv = crypto.getRandomValues(new Uint8Array(12))

    for (const tagLength of [64, 96, 128]) {
      const cipher = createCipher('AES-GCM', key)
      cipher.start({ iv, tagLength })
      cipher.update('tag length check')
      expect(cipher.finish()).toBe(true)
      expect((cipher.mode as any).tag.length()).toBe(tagLength / 8)
    }

    const badCipher = createCipher('AES-GCM', key)
    expect(() => badCipher.start({ iv, tagLength: 48 })).toThrow('Invalid GCM tag length')
  })
})

describe('AES-CBC, AES-CTR, and PKCS#7 padding validation', () => {
  it('round-trips AES-256-CBC and supports createDecryptionCipher', () => {
    const key = crypto.getRandomValues(new Uint8Array(32))
    const iv = crypto.getRandomValues(new Uint8Array(16))

    const cipher = aes.createEncryptionCipher('AES-CBC', key)
    cipher.start({ iv })
    cipher.update('CBC plaintext message!')
    expect(cipher.finish()).toBe(true)

    const decipher = aes.createDecryptionCipher('AES-CBC', key)
    decipher.start({ iv })
    decipher.update(createBuffer(cipher.output!.bytes()))
    expect(decipher.finish()).toBe(true)
    expect(decipher.output!.bytes()).toBe('CBC plaintext message!')
  })

  it('rejects tampered PKCS#7 padding in CBC mode', () => {
    const key = crypto.getRandomValues(new Uint8Array(32))
    const iv = crypto.getRandomValues(new Uint8Array(16))

    const cipher = createCipher('AES-CBC', key)
    cipher.start({ iv })
    cipher.update('valid message')
    cipher.finish()

    const ct = cipher.output!.bytes()
    // Flip a bit in the last byte of the ciphertext to corrupt padding
    const tampered = ct.slice(0, -1) + String.fromCharCode(ct.charCodeAt(ct.length - 1) ^ 0xFF)

    const decipher = createDecipher('AES-CBC', key)
    decipher.start({ iv })
    decipher.update(createBuffer(tampered))
    expect(decipher.finish()).toBe(false)
  })

  it('rejects short IV in CBC/CTR modes', () => {
    const key = crypto.getRandomValues(new Uint8Array(32))
    const cipher = createCipher('AES-CBC', key)
    expect(() => cipher.start({ iv: new Uint8Array(8) })).toThrow('Invalid IV length')
  })

  it('round-trips AES-256-CTR with partial final block', () => {
    const key = crypto.getRandomValues(new Uint8Array(32))
    const iv = crypto.getRandomValues(new Uint8Array(16))
    const msg = 'Streaming CTR message with non-multiple length'

    const cipher = createCipher('AES-CTR', key)
    cipher.start({ iv })
    cipher.update(msg)
    expect(cipher.finish()).toBe(true)

    const decipher = createDecipher('AES-CTR', key)
    decipher.start({ iv })
    decipher.update(createBuffer(cipher.output!.bytes()))
    expect(decipher.finish()).toBe(true)
    expect(decipher.output!.bytes()).toBe(msg)
  })
})
