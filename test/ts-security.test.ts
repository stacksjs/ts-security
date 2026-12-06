import { describe, expect, it } from 'bun:test'
import * as core from 'ts-security'
import * as root from '../src'

describe('ts-security top-level barrel exports', () => {
  it('resolves previously collided exports (encrypt, decrypt, sha256, sha384, sha512) cleanly', () => {
    for (const mod of [root, core]) {
      expect(typeof mod.encrypt).toBe('function')
      expect(typeof mod.decrypt).toBe('function')
      expect(typeof mod.sha1).toBe('function')
      expect(typeof mod.sha256).toBe('function')
      expect(typeof mod.sha384).toBe('function')
      expect(typeof mod.sha512).toBe('function')
      expect(typeof mod.rsaEncrypt).toBe('function')
      expect(typeof mod.rsaDecrypt).toBe('function')
      expect(typeof mod.sha256Digest.create).toBe('function')
      expect(typeof mod.createSHA384).toBe('function')
      expect(typeof mod.sha384Digest.update).toBe('function')
      expect(typeof mod.sha512Digest.create).toBe('function')
      expect(typeof mod.hybridEncrypt).toBe('function')
      expect(typeof mod.hybridDecrypt).toBe('function')
      expect(typeof mod.mlDsaSign).toBe('function')
      expect(typeof mod.mlDsaVerify).toBe('function')
      expect(typeof mod.assessQuantumReadiness).toBe('function')
    }
  })

  it('round-trips authenticated encryption and PQC hybrid encryption via top-level import', async () => {
    const { encrypted } = await root.encrypt('top-level test', 'strong-passphrase')
    expect(await root.decrypt(encrypted, 'strong-passphrase')).toBe('top-level test')

    const kp = await root.generateHybridKemKeyPair('ML-KEM-768')
    const env = await root.hybridEncrypt('quantum-safe top-level', kp.publicKey)
    const pt = await root.hybridDecrypt(env, kp.privateKey)
    expect(new TextDecoder().decode(pt)).toBe('quantum-safe top-level')
  })
})
