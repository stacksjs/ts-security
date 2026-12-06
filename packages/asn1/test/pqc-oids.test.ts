import { describe, expect, it } from 'bun:test'
import { oids } from 'ts-oids'
import { asn1 } from '../src'

describe('Post-Quantum, P-384, and modern OIDs', () => {
  const expected: Record<string, string> = {
    'ml-kem-512': '2.16.840.1.101.3.4.4.1',
    'ml-kem-768': '2.16.840.1.101.3.4.4.2',
    'ml-kem-1024': '2.16.840.1.101.3.4.4.3',
    'ml-dsa-44': '2.16.840.1.101.3.4.3.17',
    'ml-dsa-65': '2.16.840.1.101.3.4.3.18',
    'ml-dsa-87': '2.16.840.1.101.3.4.3.19',
    'slh-dsa-sha2-128s': '2.16.840.1.101.3.4.3.20',
    'slh-dsa-shake-256f': '2.16.840.1.101.3.4.3.31',
    'secp384r1': '1.3.132.0.34',
    'ecdsa-with-SHA384': '1.2.840.10045.4.3.3',
    'X25519': '1.3.101.110',
    'aes256-GCM': '2.16.840.1.101.3.4.1.46',
    'sha3-384': '2.16.840.1.101.3.4.2.9',
    'shake256': '2.16.840.1.101.3.4.2.12',
  }

  it('registers bidirectional OID mappings and round-trips through ASN.1 DER', () => {
    for (const [name, oid] of Object.entries(expected)) {
      expect(oids[name]).toBe(oid)
      expect(oids[oid]).toBe(name)

      const der = asn1.oidToDer(oid).getBytes()
      expect(asn1.derToOid(der)).toBe(oid)
    }
  })

  it('matches OIDs emitted in real WebCrypto SPKI exports for ML-KEM-768 and ML-DSA-65', async () => {
    const kemKp = await (crypto.subtle.generateKey as any)(
      { name: 'ML-KEM-768' },
      true,
      ['encapsulateBits', 'decapsulateBits'],
    )
    const kemSpki = new Uint8Array(await crypto.subtle.exportKey('spki', kemKp.publicKey))
    const kemObj = asn1.fromDer(String.fromCharCode(...kemSpki))
    const kemOidDer = kemObj.value[0].value[0].value as string
    expect(asn1.derToOid(kemOidDer)).toBe(oids['ml-kem-768'])

    const dsaKp = await (crypto.subtle.generateKey as any)(
      { name: 'ML-DSA-65' },
      true,
      ['sign', 'verify'],
    )
    const dsaSpki = new Uint8Array(await crypto.subtle.exportKey('spki', dsaKp.publicKey))
    const dsaObj = asn1.fromDer(String.fromCharCode(...dsaSpki))
    const dsaOidDer = dsaObj.value[0].value[0].value as string
    expect(asn1.derToOid(dsaOidDer)).toBe(oids['ml-dsa-65'])
  })
})
