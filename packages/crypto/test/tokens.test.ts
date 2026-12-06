import { describe, expect, it } from 'bun:test'
import { generateHybridSignKeyPair, generateMlDsaKeyPair, generateP384KeyPair } from '../src/pqc'
import { decodeTokenUnsafe, signToken, verifyToken } from '../src/tokens'

describe('Post-quantum & algorithm-pinned signed tokens', () => {
  it('signs and verifies ML-DSA-65 and ML-DSA-87 tokens with claim checks', async () => {
    for (const alg of ['ML-DSA-65', 'ML-DSA-87'] as const) {
      const kp = await generateMlDsaKeyPair(alg)
      const token = await signToken(
        { role: 'admin', scope: 'pqc:write' },
        kp.privateKey,
        {
          algorithm: alg,
          kid: 'key-2026-01',
          issuer: 'https://auth.example.com',
          subject: 'user-42',
          audience: 'api.example.com',
          expiresIn: 300,
        },
      )

      const verified = await verifyToken(token, kp.publicKey, {
        algorithms: [alg],
        issuer: 'https://auth.example.com',
        subject: 'user-42',
        audience: 'api.example.com',
      })
      expect(verified.header.alg).toBe(alg)
      expect(verified.header.kid).toBe('key-2026-01')
      expect(verified.payload.role).toBe('admin')
    }
  })

  it('signs and verifies hybrid ECDSA-P384+ML-DSA-65 and ES384 tokens', async () => {
    const hybridKp = await generateHybridSignKeyPair('ML-DSA-65')
    const hybridToken = await signToken({ tier: 'enterprise' }, hybridKp.privateKey, {
      algorithm: 'ECDSA-P384+ML-DSA-65',
      expiresIn: 60,
    })
    const verifiedHybrid = await verifyToken(hybridToken, hybridKp.publicKey, {
      algorithms: ['ECDSA-P384+ML-DSA-65'],
    })
    expect(verifiedHybrid.payload.tier).toBe('enterprise')

    const p384Kp = await generateP384KeyPair()
    const es384Token = await signToken({ mode: 'interim' }, p384Kp.privateKey, {
      algorithm: 'ES384',
      expiresIn: 60,
    })
    const verifiedEs384 = await verifyToken(es384Token, p384Kp.publicKey, {
      algorithms: ['ES384'],
    })
    expect(verifiedEs384.payload.mode).toBe('interim')
  })

  it('rejects alg:none, algorithm downgrade, tampering, expiry, and nbf violations', async () => {
    const kp = await generateMlDsaKeyPair('ML-DSA-65')
    const token = await signToken({ user: 'alice' }, kp.privateKey, {
      algorithm: 'ML-DSA-65',
      nowSeconds: 1000,
      expiresIn: 60,
      notBefore: 990,
      issuer: 'issuer-a',
    })

    // Algorithm pinning prevents alg substitution
    await expect(verifyToken(token, kp.publicKey, { algorithms: ['ES384'], nowSeconds: 1010 })).rejects.toThrow('not in pinned algorithms')

    // alg: none attack rejected
    const fakeNone = `${Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url')}.${token.split('.')[1]}.AA`
    await expect(verifyToken(fakeNone, kp.publicKey, { algorithms: ['ML-DSA-65'] })).rejects.toThrow('not in pinned algorithms')

    // Tampered payload rejected
    const parts = token.split('.')
    const tamperedPayload = Buffer.from(JSON.stringify({ user: 'mallory', iat: 1000, exp: 1060 })).toString('base64url')
    await expect(verifyToken(`${parts[0]}.${tamperedPayload}.${parts[2]}`, kp.publicKey, { algorithms: ['ML-DSA-65'], nowSeconds: 1010 })).rejects.toThrow('verification failed')

    // Expired token rejected
    await expect(verifyToken(token, kp.publicKey, { algorithms: ['ML-DSA-65'], nowSeconds: 1061 })).rejects.toThrow('expired')

    // Not-before violation rejected
    await expect(verifyToken(token, kp.publicKey, { algorithms: ['ML-DSA-65'], nowSeconds: 980 })).rejects.toThrow('not yet valid')

    // Issuer mismatch rejected
    await expect(verifyToken(token, kp.publicKey, { algorithms: ['ML-DSA-65'], nowSeconds: 1010, issuer: 'issuer-b' })).rejects.toThrow('issuer')

    // Unsafe decode returns header/payload without throwing
    expect(decodeTokenUnsafe(token).header.alg).toBe('ML-DSA-65')
  })
})
