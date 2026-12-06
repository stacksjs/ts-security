import { describe, expect, it } from 'bun:test'
import { constantTimeEqual } from '../src/key'
import {
  assessQuantumReadiness,
  exportPrivateKeyPem,
  exportPublicKeyPem,
  generateHybridKemKeyPair,
  generateHybridSignKeyPair,
  generateMlDsaKeyPair,
  generateMlKemKeyPair,
  generateP384KeyPair,
  hybridDecrypt,
  hybridDecryptMulti,
  hybridEncrypt,
  hybridEncryptMulti,
  hybridKemDecapsulate,
  hybridKemEncapsulate,
  hybridSign,
  hybridVerify,
  importPrivateKeyPem,
  importPublicKeyPem,
  mlDsaSign,
  mlDsaVerify,
  mlKemDecapsulate,
  mlKemEncapsulate,
  p384Sign,
  p384Verify,
  PQC_RECOMMENDATIONS,
} from '../src/pqc'

describe('FIPS 203 ML-KEM', () => {
  it('encapsulates and decapsulates matching 32-byte shared secrets for ML-KEM-768 and ML-KEM-1024', async () => {
    for (const variant of ['ML-KEM-768', 'ML-KEM-1024'] as const) {
      const kp = await generateMlKemKeyPair(variant)
      const { ciphertext, sharedSecret, algorithm } = await mlKemEncapsulate(kp.publicKey, variant)
      expect(algorithm).toBe(variant)
      expect(sharedSecret.length).toBe(32)
      expect(ciphertext.length).toBe(variant === 'ML-KEM-768' ? 1088 : 1568)

      const decapped = await mlKemDecapsulate(kp.privateKey, ciphertext, variant)
      expect(constantTimeEqual(sharedSecret, decapped)).toBe(true)

      // Tampering with ciphertext yields a different implicit-rejection shared secret
      const tampered = ciphertext.slice()
      tampered[0] ^= 0xFF
      const badDecapped = await mlKemDecapsulate(kp.privateKey, tampered, variant)
      expect(constantTimeEqual(sharedSecret, badDecapped)).toBe(false)
    }
  })

  it('round-trips ML-KEM-768 keys through SPKI and PKCS#8 PEM', async () => {
    const kp = await generateMlKemKeyPair('ML-KEM-768')
    const pubPem = await exportPublicKeyPem(kp.publicKey)
    const privPem = await exportPrivateKeyPem(kp.privateKey)
    expect(pubPem).toContain('-----BEGIN PUBLIC KEY-----')
    expect(privPem).toContain('-----BEGIN PRIVATE KEY-----')

    const pub = await importPublicKeyPem(pubPem, 'ML-KEM-768')
    const priv = await importPrivateKeyPem(privPem, 'ML-KEM-768')
    const { ciphertext, sharedSecret } = await mlKemEncapsulate(pub, 'ML-KEM-768')
    const decapped = await mlKemDecapsulate(priv, ciphertext, 'ML-KEM-768')
    expect(constantTimeEqual(sharedSecret, decapped)).toBe(true)
  })
})

describe('Hybrid X25519MLKEM768 / X25519MLKEM1024 KEM & Encryption', () => {
  it('encapsulates and decapsulates matching 32-byte shared secrets', async () => {
    for (const variant of ['ML-KEM-768', 'ML-KEM-1024'] as const) {
      const kp = await generateHybridKemKeyPair(variant)
      const { ciphertext, sharedSecret } = await hybridKemEncapsulate(kp.publicKey)
      expect(sharedSecret.length).toBe(32)
      expect(ciphertext.ephemeralPublicKey.length).toBe(32)

      const decapped = await hybridKemDecapsulate(kp.privateKey, ciphertext)
      expect(constantTimeEqual(sharedSecret, decapped)).toBe(true)
    }
  })

  it('encrypts and decrypts authenticated envelopes with hybridEncrypt/hybridDecrypt', async () => {
    const recipient = await generateHybridKemKeyPair('ML-KEM-768')
    const message = 'Replacing RSA-2048 encryption with X25519MLKEM768 + AES-256-GCM!'

    const envelope = await hybridEncrypt(message, recipient.publicKey, {
      additionalData: 'context:user-123',
    })
    expect(envelope.version).toBe(1)
    expect(envelope.algorithm).toBe('X25519MLKEM768-AES-256-GCM')

    const decrypted = await hybridDecrypt(envelope, recipient.privateKey, {
      additionalData: 'context:user-123',
    })
    expect(new TextDecoder().decode(decrypted)).toBe(message)

    // Wrong AAD must fail authentication
    await expect(
      hybridDecrypt(envelope, recipient.privateKey, { additionalData: 'context:wrong' }),
    ).rejects.toThrow()

    // Wrong recipient private key must fail authentication
    const other = await generateHybridKemKeyPair('ML-KEM-768')
    await expect(
      hybridDecrypt(envelope, other.privateKey, { additionalData: 'context:user-123' }),
    ).rejects.toThrow()
  })
})

describe('FIPS 204 ML-DSA Digital Signatures', () => {
  it('signs and verifies messages across ML-DSA-44, ML-DSA-65, and ML-DSA-87', async () => {
    for (const variant of ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'] as const) {
      const kp = await generateMlDsaKeyPair(variant)
      const sig = await mlDsaSign('quantum-resistant artifact', kp.privateKey, variant)
      expect(await mlDsaVerify('quantum-resistant artifact', sig, kp.publicKey, variant)).toBe(true)
      expect(await mlDsaVerify('tampered artifact', sig, kp.publicKey, variant)).toBe(false)

      const tamperedSig = sig.slice()
      tamperedSig[0] ^= 0x01
      expect(await mlDsaVerify('quantum-resistant artifact', tamperedSig, kp.publicKey, variant)).toBe(false)
    }
  })

  it('round-trips ML-DSA-87 keys through SPKI and PKCS#8 PEM', async () => {
    const kp = await generateMlDsaKeyPair('ML-DSA-87')
    const pubPem = await exportPublicKeyPem(kp.publicKey)
    const privPem = await exportPrivateKeyPem(kp.privateKey)

    const pub = await importPublicKeyPem(pubPem, 'ML-DSA-87')
    const priv = await importPrivateKeyPem(privPem, 'ML-DSA-87')
    const sig = await mlDsaSign('cnsa 2.0 signed payload', priv, 'ML-DSA-87')
    expect(await mlDsaVerify('cnsa 2.0 signed payload', sig, pub, 'ML-DSA-87')).toBe(true)
  })
})

describe('NSA Interim ECDSA P-384 and Hybrid Dual Signatures', () => {
  it('signs and verifies with ECDSA P-384 + SHA-384 and PEM round-trip', async () => {
    const kp = await generateP384KeyPair()
    const pubPem = await exportPublicKeyPem(kp.publicKey)
    const privPem = await exportPrivateKeyPem(kp.privateKey)
    const pub = await importPublicKeyPem(pubPem, 'ECDSA-P384')
    const priv = await importPrivateKeyPem(privPem, 'ECDSA-P384')

    const sig = await p384Sign('interim NSA guidance', priv)
    expect(await p384Verify('interim NSA guidance', sig, pub)).toBe(true)
    expect(await p384Verify('altered message', sig, pub)).toBe(false)
  })

  it('requires BOTH classical P-384 and post-quantum ML-DSA signatures to pass in hybridVerify', async () => {
    const kp = await generateHybridSignKeyPair('ML-DSA-65')
    const sig = await hybridSign('dual-signed release manifest', kp.privateKey)
    expect(sig.algorithm).toBe('ECDSA-P384+ML-DSA-65')
    expect(await hybridVerify('dual-signed release manifest', sig, kp.publicKey)).toBe(true)

    // Tampering classical component alone must fail
    const badClassical = { ...sig, classical: sig.classical.slice() }
    badClassical.classical[0] ^= 0xFF
    expect(await hybridVerify('dual-signed release manifest', badClassical, kp.publicKey)).toBe(false)

    // Tampering post-quantum component alone must fail
    const badPq = { ...sig, postQuantum: sig.postQuantum.slice() }
    badPq.postQuantum[0] ^= 0xFF
    expect(await hybridVerify('dual-signed release manifest', badPq, kp.publicKey)).toBe(false)
  })
})

describe('assessQuantumReadiness', () => {
  it('scores X25519MLKEM768 + P-384 + AES-256-GCM + SHA-384 at 96/100 (best open-web today)', () => {
    const report = assessQuantumReadiness({
      tlsKeyExchange: PQC_RECOMMENDATIONS.tlsKeyExchange,
      certificateKeyType: PQC_RECOMMENDATIONS.interimTlsCertificateCurve,
      symmetricCipher: PQC_RECOMMENDATIONS.symmetricCipher,
      hashAlgorithm: PQC_RECOMMENDATIONS.hash,
    })
    expect(report.score).toBe(96)
    expect(report.status).toBe('post-quantum-ready-interim')
  })

  it('scores native post-quantum certificates + hybrid/PQ KEM at 100/100', () => {
    const report = assessQuantumReadiness({
      tlsKeyExchange: 'X25519MLKEM768',
      certificateKeyType: 'MTC',
      symmetricCipher: 'AES-256-GCM',
      hashAlgorithm: 'SHA-384',
    })
    expect(report.score).toBe(100)
    expect(report.status).toBe('post-quantum-native')
  })

  it('flags legacy RSA-2048 + classical ECDHE + AES-128 as vulnerable to HNDL', () => {
    const report = assessQuantumReadiness({
      tlsKeyExchange: 'X25519',
      certificateKeyType: 'RSA-2048',
      symmetricCipher: 'AES-128-GCM',
      hashAlgorithm: 'SHA-256',
    })
    expect(report.score).toBeLessThan(40)
    expect(report.status).toBe('vulnerable-hndl')
    expect(report.findings.some(f => f.severity === 'critical')).toBe(true)
  })
})

describe('Multi-Recipient Post-Quantum Hybrid Encryption', () => {
  it('encrypts once and allows multiple X25519MLKEM768 and X25519MLKEM1024 recipients to decrypt', async () => {
    const alice = await generateHybridKemKeyPair('ML-KEM-768')
    const bob = await generateHybridKemKeyPair('ML-KEM-1024')
    const carol = await generateHybridKemKeyPair('ML-KEM-768')

    const envelope = await hybridEncryptMulti(
      'top-secret multi-recipient payload',
      [
        { id: 'alice-primary', publicKey: alice.publicKey },
        { id: 'bob-recovery', publicKey: bob.publicKey },
      ],
      { additionalData: 'vault:team-alpha' },
    )

    expect(envelope.version).toBe(1)
    expect(envelope.cipher).toBe('AES-256-GCM')
    expect(envelope.keyWrap).toBe('AES-256-KW')
    expect(envelope.recipients).toHaveLength(2)

    const alicePlain = await hybridDecryptMulti(envelope, 'alice-primary', alice.privateKey, {
      additionalData: 'vault:team-alpha',
    })
    const bobPlain = await hybridDecryptMulti(envelope, 'bob-recovery', bob.privateKey, {
      additionalData: 'vault:team-alpha',
    })
    expect(new TextDecoder().decode(alicePlain)).toBe('top-secret multi-recipient payload')
    expect(new TextDecoder().decode(bobPlain)).toBe('top-secret multi-recipient payload')

    // Unauthorized recipient or wrong key must fail
    await expect(
      hybridDecryptMulti(envelope, 'alice-primary', carol.privateKey, { additionalData: 'vault:team-alpha' }),
    ).rejects.toThrow()
    await expect(
      hybridDecryptMulti(envelope, 'carol', carol.privateKey, { additionalData: 'vault:team-alpha' }),
    ).rejects.toThrow()
  })

  it('rejects tampered recipient manifest, wrong AAD, and duplicate recipient IDs', async () => {
    const alice = await generateHybridKemKeyPair('ML-KEM-768')
    const bob = await generateHybridKemKeyPair('ML-KEM-768')

    await expect(
      hybridEncryptMulti('dup', [
        { id: 'same', publicKey: alice.publicKey },
        { id: 'same', publicKey: bob.publicKey },
      ]),
    ).rejects.toThrow()

    const envelope = await hybridEncryptMulti(
      'manifest-bound',
      [
        { id: 'alice', publicKey: alice.publicKey },
        { id: 'bob', publicKey: bob.publicKey },
      ],
      { additionalData: 'ctx-1' },
    )

    // Wrong AAD fails
    await expect(
      hybridDecryptMulti(envelope, 'alice', alice.privateKey, { additionalData: 'ctx-2' }),
    ).rejects.toThrow()

    // Stripping Bob from the envelope breaks manifest AAD authentication
    const stripped = { ...envelope, recipients: [envelope.recipients[0]] }
    await expect(
      hybridDecryptMulti(stripped, 'alice', alice.privateKey, { additionalData: 'ctx-1' }),
    ).rejects.toThrow()
  })
})
