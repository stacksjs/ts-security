import { describe, expect, it } from 'bun:test'
import { constantTimeEqual, randomBytes } from '../src/key'
import {
  exportHybridKemPrivateKey,
  exportHybridKemPublicKey,
  exportHybridSignPrivateKey,
  exportHybridSignPublicKey,
  exportPrivateKeyPem,
  generateHybridKemKeyPair,
  generateHybridSignKeyPair,
  generateMlDsaKeyPair,
  hybridDecrypt,
  hybridEncrypt,
  hybridSign,
  hybridVerify,
  importHybridKemPrivateKey,
  importHybridKemPublicKey,
  importHybridSignPrivateKey,
  importHybridSignPublicKey,
} from '../src/pqc'
import {
  decryptJsonSecret,
  decryptPrivateKeyPem,
  ed25519Sign,
  ed25519Verify,
  encryptJsonSecret,
  encryptPrivateKeyPem,
  estimatePasswordStrength,
  generateEd25519KeyPair,
  generatePassphrase,
  generateX25519KeyPair,
  unwrapKey,
  unwrapKeyGcm,
  wipeBytes,
  wrapKey,
  wrapKeyGcm,
  x25519DeriveSharedSecret,
} from '../src/vault'

describe('Key wrapping (RFC 3394 AES-256-KW & AES-256-GCM)', () => {
  it('wraps and unwraps a 256-bit DEK with AES-256-KW and detects tampering', async () => {
    const kek = randomBytes(32)
    const dek = randomBytes(32)
    const wrapped = await wrapKey(dek, kek)
    expect(wrapped.length).toBe(40) // 32 + 8-byte RFC 3394 integrity header

    const unwrapped = await unwrapKey(wrapped, kek)
    expect(constantTimeEqual(dek, unwrapped)).toBe(true)

    const tampered = wrapped.slice()
    tampered[0] ^= 0xFF
    await expect(unwrapKey(tampered, kek)).rejects.toThrow()
    await expect(unwrapKey(wrapped, randomBytes(32))).rejects.toThrow()
  })

  it('wraps and unwraps a DEK with AES-256-GCM + AAD context binding', async () => {
    const kek = randomBytes(32)
    const dek = randomBytes(32)
    const wrapped = await wrapKeyGcm(dek, kek, { additionalData: 'kms:key-v1' })
    const unwrapped = await unwrapKeyGcm(wrapped, kek, { additionalData: 'kms:key-v1' })
    expect(constantTimeEqual(dek, unwrapped)).toBe(true)
    await expect(unwrapKeyGcm(wrapped, kek, { additionalData: 'kms:wrong' })).rejects.toThrow()
  })
})

describe('wipeBytes secret zeroization', () => {
  it('overwrites buffers with zeros in-place', () => {
    const secret = new Uint8Array([1, 2, 3, 4, 5, 255])
    wipeBytes(secret, null, undefined)
    expect(secret).toEqual(new Uint8Array(6))
  })
})

describe('Native Ed25519 & X25519 helpers', () => {
  it('signs and verifies with Ed25519', async () => {
    const kp = await generateEd25519KeyPair()
    const sig = await ed25519Sign('hello ed25519', kp.privateKey)
    expect(sig.length).toBe(64)
    expect(await ed25519Verify('hello ed25519', sig, kp.publicKey)).toBe(true)
    expect(await ed25519Verify('tampered', sig, kp.publicKey)).toBe(false)
  })

  it('derives matching 32-byte X25519 shared secrets', async () => {
    const alice = await generateX25519KeyPair()
    const bob = await generateX25519KeyPair()
    const s1 = await x25519DeriveSharedSecret(alice.privateKey, bob.publicKey)
    const s2 = await x25519DeriveSharedSecret(bob.privateKey, alice.publicKey)
    expect(s1.length).toBe(32)
    expect(constantTimeEqual(s1, s2)).toBe(true)
  })
})

describe('Passphrase generator and strength estimator', () => {
  it('generates high-entropy passphrases and supports grouping', () => {
    const p1 = generatePassphrase(24)
    const p2 = generatePassphrase(24)
    expect(p1.length).toBe(24)
    expect(p1).not.toBe(p2)

    const grouped = generatePassphrase(16, { groupSize: 4, separator: '-' })
    expect(grouped.split('-').length).toBe(4)
    expect(() => generatePassphrase(4)).toThrow(RangeError)
  })

  it('distinguishes weak vs strong passwords accurately', () => {
    const weak = estimatePasswordStrength('123456')
    expect(weak.score).toBe(0)
    expect(weak.label).toBe('very-weak')
    expect(weak.suggestions.length).toBeGreaterThan(0)

    const repeated = estimatePasswordStrength('aaaaaaaaaaaaaaaa')
    expect(repeated.score).toBeLessThanOrEqual(1)

    const strong = estimatePasswordStrength(generatePassphrase(24))
    expect(strong.score).toBe(4)
    expect(strong.label).toBe('very-strong')
    expect(strong.entropyBits).toBeGreaterThan(100)
  })
})

describe('Encrypted PEM & Hybrid PQC Key Bundle Storage', () => {
  it('encrypts and decrypts an ML-DSA-65 PKCS#8 private key PEM with passphrase protection', async () => {
    const kp = await generateMlDsaKeyPair('ML-DSA-65')
    const rawPem = await exportPrivateKeyPem(kp.privateKey)

    const encPem = await encryptPrivateKeyPem(rawPem, 'vault-passphrase', { iterations: 100_000 })
    expect(encPem).toContain('-----BEGIN TS-SECURITY ENCRYPTED PRIVATE KEY-----')
    expect(encPem).not.toContain('-----BEGIN PRIVATE KEY-----')

    const decPem = await decryptPrivateKeyPem(encPem, 'vault-passphrase')
    expect(decPem).toBe(rawPem)

    await expect(decryptPrivateKeyPem(encPem, 'wrong-passphrase')).rejects.toThrow()
  })

  it('round-trips Hybrid KEM and Hybrid Sign keypairs through encrypted JSON secret bundles', async () => {
    const kemKp = await generateHybridKemKeyPair('ML-KEM-768')
    const pubBundle = await exportHybridKemPublicKey(kemKp.publicKey)
    const privBundle = await exportHybridKemPrivateKey(kemKp.privateKey)

    const sealedPriv = await encryptJsonSecret(privBundle, 'kem-pass', { iterations: 100_000 })
    const restoredPub = await importHybridKemPublicKey(pubBundle)
    const restoredPriv = await importHybridKemPrivateKey(
      await decryptJsonSecret(sealedPriv, 'kem-pass'),
    )

    const ct = await hybridEncrypt('persisted hybrid kem payload', restoredPub)
    const pt = await hybridDecrypt(ct, restoredPriv)
    expect(new TextDecoder().decode(pt)).toBe('persisted hybrid kem payload')

    const signKp = await generateHybridSignKeyPair('ML-DSA-65')
    const signPub = await importHybridSignPublicKey(await exportHybridSignPublicKey(signKp.publicKey))
    const signPriv = await importHybridSignPrivateKey(await exportHybridSignPrivateKey(signKp.privateKey))
    const sig = await hybridSign('persisted hybrid sig', signPriv)
    expect(await hybridVerify('persisted hybrid sig', sig, signPub)).toBe(true)
  })
})
