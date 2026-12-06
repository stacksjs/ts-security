import { describe, expect, it } from 'bun:test'
import {
  DEFAULT_PBKDF2_ITERATIONS,
  decrypt,
  decryptEnvelope,
  decryptWithKey,
  encrypt,
  encryptEnvelope,
  encryptWithKey,
  hkdf,
} from '../src/encrypt'
import { blake2b512, hmac, sha3_256, sha3_384, sha3_512, sha384, verifyHmac } from '../src/hash'
import { constantTimeEqual, generateHex, generateKey, randomBytes, randomInt } from '../src/key'
import { bcrypt, hashPassword, needsRehash, verifyPassword, verifyPasswordSafe } from '../src/password'

describe('AES-GCM encrypt/decrypt', () => {
  it('round-trips a message', async () => {
    const result = await encrypt('Hello, World!', 'correct horse battery staple')
    expect(result.algorithm).toBe('AES-GCM')
    const plaintext = await decrypt(result.encrypted, 'correct horse battery staple')
    expect(plaintext).toBe('Hello, World!')
  })

  it('always uses authenticated AES-GCM', async () => {
    const result = await encrypt('secret', 'pw')
    expect(result.algorithm).toBe('AES-GCM')
  })

  it('produces a unique salt and IV per call (no nonce reuse)', async () => {
    const a = await encrypt('same message', 'same passphrase')
    const b = await encrypt('same message', 'same passphrase')
    // Distinct IVs and distinct ciphertext for identical inputs.
    expect(a.iv).not.toBe(b.iv)
    expect(a.encrypted).not.toBe(b.encrypted)
  })

  it('rejects tampered ciphertext via the GCM auth tag', async () => {
    const { encrypted } = await encrypt('do not tamper', 'pw')
    const buf = Buffer.from(encrypted, 'base64')
    buf[buf.length - 1] ^= 0xFF // flip a bit in the auth tag region
    await expect(decrypt(buf.toString('base64'), 'pw')).rejects.toThrow()
  })

  it('fails to decrypt with the wrong passphrase', async () => {
    const { encrypted } = await encrypt('top secret', 'right-pass')
    await expect(decrypt(encrypted, 'wrong-pass')).rejects.toThrow()
  })

  it('rejects ciphertext that is too short to contain salt + IV + tag', async () => {
    await expect(decrypt('AAAA', 'pw')).rejects.toThrow('too short')
  })

  it('rejects a custom IV that is not exactly 12 bytes', async () => {
    await expect(encrypt('x', 'pw', { iv: new Uint8Array(16) })).rejects.toThrow('12 bytes')
    await expect(encrypt('x', 'pw', { iv: new Uint8Array(8) })).rejects.toThrow('12 bytes')
  })

  it('accepts a valid 12-byte custom IV', async () => {
    const iv = randomBytes(12)
    const { encrypted } = await encrypt('with custom iv', 'pw', { iv })
    expect(await decrypt(encrypted, 'pw')).toBe('with custom iv')
  })

  it('supports keyLength option on both encrypt and decrypt', async () => {
    const { encrypted } = await encrypt('aes-192 payload', 'pw', { keyLength: 192 })
    expect(await decrypt(encrypted, 'pw', { keyLength: 192 })).toBe('aes-192 payload')
  })

  it('binds and verifies Additional Authenticated Data (AAD)', async () => {
    const { encrypted } = await encrypt('payload', 'pw', { additionalData: 'tenant:42' })
    expect(await decrypt(encrypted, 'pw', { additionalData: 'tenant:42' })).toBe('payload')
    await expect(decrypt(encrypted, 'pw', { additionalData: 'tenant:99' })).rejects.toThrow()
    await expect(decrypt(encrypted, 'pw')).rejects.toThrow()
  })

  it('uses >= 600,000 PBKDF2 iterations by default and rejects weak iteration counts', async () => {
    expect(DEFAULT_PBKDF2_ITERATIONS).toBeGreaterThanOrEqual(600_000)
    await expect(encrypt('msg', 'pw', { iterations: 1000 })).rejects.toThrow('iterations')
    const legacy = await encrypt('legacy', 'pw', { iterations: 100_000 })
    expect(await decrypt(legacy.encrypted, 'pw', { iterations: 100_000 })).toBe('legacy')
  })

  it('supports raw 256-bit key encryptWithKey/decryptWithKey with AAD', async () => {
    const key = randomBytes(32)
    const { encrypted } = await encryptWithKey('quantum-safe data', key, { additionalData: 'v1' })
    const plain = await decryptWithKey(encrypted, key, { additionalData: 'v1' })
    expect(new TextDecoder().decode(plain)).toBe('quantum-safe data')
    await expect(decryptWithKey(encrypted, key, { additionalData: 'v2' })).rejects.toThrow()
    await expect(encryptWithKey('x', randomBytes(10))).rejects.toThrow('16, 24, or 32 bytes')
  })

  it('derives deterministic domain-separated keys with HKDF-SHA-384', async () => {
    const ikm = randomBytes(32)
    const salt = randomBytes(32)
    const k1 = await hkdf(ikm, { salt, info: 'ts-security:enc', length: 32 })
    const k2 = await hkdf(ikm, { salt, info: 'ts-security:enc', length: 32 })
    const k3 = await hkdf(ikm, { salt, info: 'ts-security:mac', length: 32 })
    expect(k1.length).toBe(32)
    expect(constantTimeEqual(k1, k2)).toBe(true)
    expect(constantTimeEqual(k1, k3)).toBe(false)
  })

  it('encrypts/decrypts self-describing v2 envelopes and authenticates header metadata', async () => {
    const env = await encryptEnvelope('crypto-agile secret', 'passphrase', {
      iterations: 200_000,
      kid: 'kek-2026',
      additionalData: 'doc:99',
    })
    expect(env.v).toBe(2)
    expect(env.alg).toBe('AES-256-GCM')
    expect(env.iter).toBe(200_000)
    expect(env.kid).toBe('kek-2026')

    expect(await decryptEnvelope(env, 'passphrase', { additionalData: 'doc:99' })).toBe('crypto-agile secret')

    // Tampering with authenticated header (kid or iter) must fail
    await expect(decryptEnvelope({ ...env, kid: 'kek-evil' }, 'passphrase', { additionalData: 'doc:99' })).rejects.toThrow()
    // DoS iteration count > 5,000,000 must be rejected before running PBKDF2
    await expect(decryptEnvelope({ ...env, iter: 99_999_999 }, 'passphrase')).rejects.toThrow(RangeError)
  })
})

describe('modern hashing and HMAC verification', () => {
  it('computes SHA-384, SHA-3, and BLAKE2b-512 digests', () => {
    expect(sha384('abc')).toBe(
      'cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7',
    )
    expect(sha3_256('abc')).toBe('3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532')
    expect(sha3_384('abc').length).toBe(96)
    expect(sha3_512('abc').length).toBe(128)
    expect(blake2b512('abc').length).toBe(128)
  })

  it('verifies HMAC-SHA-384 in constant time', () => {
    const key = randomBytes(32)
    const mac = hmac('important message', key, 'sha384')
    expect(mac.length).toBe(96)
    expect(verifyHmac('important message', key, mac, 'sha384')).toBe(true)
    expect(verifyHmac('tampered message', key, mac, 'sha384')).toBe(false)
  })
})

describe('app key generation and random utilities', () => {
  it('generates a key with >= 256 bits of entropy by default', () => {
    const key = generateKey()
    expect(key.startsWith('base64:')).toBe(true)
    const raw = Buffer.from(key.slice('base64:'.length), 'base64')
    expect(raw.length).toBe(32) // 32 bytes = 256 bits
  })

  it('produces distinct keys each call', () => {
    expect(generateKey()).not.toBe(generateKey())
    expect(generateHex()).not.toBe(generateHex())
  })

  it('chunks randomBytes requests larger than 65536 bytes and validates length', () => {
    expect(randomBytes(70000).length).toBe(70000)
    expect(() => randomBytes(-1)).toThrow(RangeError)
  })

  it('compares values in constant time', () => {
    expect(constantTimeEqual('abc', 'abc')).toBe(true)
    expect(constantTimeEqual('abc', 'abd')).toBe(false)
    expect(constantTimeEqual('abc', 'abcd')).toBe(false)
  })
})

describe('randomInt', () => {
  it('stays within the inclusive range', () => {
    for (let i = 0; i < 5000; i++) {
      const v = randomInt(1, 6)
      expect(v).toBeGreaterThanOrEqual(1)
      expect(v).toBeLessThanOrEqual(6)
    }
  })

  it('handles a single-value range and validates bounds', () => {
    expect(randomInt(5, 5)).toBe(5)
    expect(() => randomInt(10, 5)).toThrow(RangeError)
    expect(() => randomInt(1.5, 5)).toThrow(RangeError)
  })
})

describe('password hashing', () => {
  it('defaults to argon2id and verifies correctly', async () => {
    const hash = await hashPassword('s3cr3t-pw')
    expect(hash.startsWith('$argon2id$')).toBe(true)
    expect(await verifyPassword('s3cr3t-pw', hash)).toBe(true)
    expect(await verifyPassword('wrong-pw', hash)).toBe(false)
  })

  it('supports argon2id with configurable cost', async () => {
    const hash = await hashPassword('s3cr3t-pw', { algorithm: 'argon2id', timeCost: 2 })
    expect(hash.startsWith('$argon2id$')).toBe(true)
    expect(await verifyPassword('s3cr3t-pw', hash)).toBe(true)
  })

  it('rejects >72-byte bcrypt passwords unless explicitly allowed', async () => {
    const longPassword = 'a'.repeat(80)
    await expect(bcrypt(longPassword, 10)).rejects.toThrow('72-byte')
    const hash = await bcrypt(longPassword, 10, { allowBcryptTruncation: true })
    expect(await verifyPassword(longPassword, hash)).toBe(true)
  })

  it('validates bcrypt cost bounds', async () => {
    await expect(bcrypt('pw', 3)).rejects.toThrow(RangeError)
    await expect(bcrypt('pw', 32)).rejects.toThrow(RangeError)
  })

  it('detects outdated algorithms/costs via needsRehash and supports timing-safe verifyPasswordSafe', async () => {
    const argonHash = await hashPassword('s3cr3t-pw', { algorithm: 'argon2id', memoryCost: 65536, timeCost: 3 })
    const weakArgon = await hashPassword('s3cr3t-pw', { algorithm: 'argon2id', memoryCost: 16384, timeCost: 2 })
    const bcryptHash = await bcrypt('s3cr3t-pw', 10)

    expect(needsRehash(argonHash)).toBe(false)
    expect(needsRehash(weakArgon)).toBe(true)
    expect(needsRehash(bcryptHash)).toBe(true) // default target is argon2id
    expect(needsRehash(bcryptHash, { algorithm: 'bcrypt', cost: 10 })).toBe(false)
    expect(needsRehash(bcryptHash, { algorithm: 'bcrypt', cost: 12 })).toBe(true)
    expect(needsRehash('invalid-hash-format')).toBe(true)

    expect(await verifyPasswordSafe('s3cr3t-pw', argonHash)).toBe(true)
    expect(await verifyPasswordSafe('wrong-pw', argonHash)).toBe(false)
    expect(await verifyPasswordSafe('s3cr3t-pw', null)).toBe(false)
    expect(await verifyPasswordSafe('s3cr3t-pw', undefined)).toBe(false)
  })
})
