import { describe, expect, it } from 'bun:test'
import { sha256 } from '@stacksjs/ts-hash'
import { detectSubtleCrypto, generateKeyPair } from '../src'

function generateKeyPairAsync(bits: number, e?: number, options?: any): Promise<any> {
  return new Promise((resolve, reject) => {
    generateKeyPair(bits, e, options, (err, kp) => {
      if (err) reject(err)
      else resolve(kp)
    })
  })
}

describe('RSA security hardening and bug fixes', () => {
  it('rejects weak RSA key sizes (< 2048 bits) unless allowWeakKeySize is set', async () => {
    await expect(generateKeyPairAsync(512)).rejects.toThrow('insecure')
    await expect(generateKeyPairAsync(1024)).rejects.toThrow('insecure')
  })

  it('generates a 2048-bit key pair via WebCrypto and round-trips RSASSA-PKCS1-v1_5 sign/verify', async () => {
    const kp = await generateKeyPairAsync(2048)
    expect(kp.privateKey.n.bitLength()).toBe(2048)
    expect(kp.publicKey.n.bitLength()).toBe(2048)

    const md = sha256.create()
    md.update('legacy RSA interop test')
    const digest = md.digest().bytes()

    // Recreate md for signing since digest() was consumed
    const mdForSign = sha256.create()
    mdForSign.update('legacy RSA interop test')
    const sig = kp.privateKey.sign(mdForSign, 'RSASSA-PKCS1-V1_5')

    expect(kp.publicKey.verify(digest, sig, 'RSASSA-PKCS1-V1_5')).toBe(true)

    const badMd = sha256.create()
    badMd.update('tampered message')
    expect(kp.publicKey.verify(badMd.digest().bytes(), sig, 'RSASSA-PKCS1-V1_5')).toBe(false)
  })

  it('round-trips RSA-OAEP encryption/decryption with SHA-256', async () => {
    const kp = await generateKeyPairAsync(2048)
    const msg = 'oaep-sha256-secret'
    const ct = kp.publicKey.encrypt(msg, 'RSA-OAEP', { md: sha256.create() })
    const pt = kp.privateKey.decrypt(ct, 'RSA-OAEP', { md: sha256.create() })
    expect(pt).toBe(msg)
  })

  it('detects SubtleCrypto cleanly via globalThis without ReferenceError', () => {
    expect(detectSubtleCrypto('generateKey')).toBe(true)
    expect(detectSubtleCrypto('nonExistentMethod')).toBe(false)
  })
})
