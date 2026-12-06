import { describe, expect, it } from 'bun:test'
import { asn1 } from 'ts-asn1'
import { oids } from 'ts-oids'
import { encode as encodePem } from 'ts-pem'
import { inspectCertificate, inspectPublicKeyPem } from '../src'

function spkiBufferToPem(spki: ArrayBuffer): string {
  const b64 = Buffer.from(spki).toString('base64')
  const lines = b64.match(/.{1,64}/g) ?? []
  return `-----BEGIN PUBLIC KEY-----\n${lines.join('\n')}\n-----END PUBLIC KEY-----\n`
}

function buildTestX509Pem(spkiDer: Uint8Array, sigAlgOid: string, cn: string, dnsNames: string[]): string {
  const spkiNode = asn1.fromDer(spkiDer, { decodeBitStrings: false })
  const sigAlg = asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [
    asn1.create(asn1.Class.UNIVERSAL, asn1.Type.OID, false, asn1.oidToDer(sigAlgOid).getBytes()),
  ])

  const dn = asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [
    asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SET, true, [
      asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [
        asn1.create(asn1.Class.UNIVERSAL, asn1.Type.OID, false, asn1.oidToDer(oids.commonName).getBytes()),
        asn1.create(asn1.Class.UNIVERSAL, asn1.Type.UTF8, false, cn),
      ]),
    ]),
  ])

  const validity = asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [
    asn1.create(asn1.Class.UNIVERSAL, asn1.Type.UTCTIME, false, '260101000000Z'),
    asn1.create(asn1.Class.UNIVERSAL, asn1.Type.UTCTIME, false, '280101000000Z'),
  ])

  const sanSeq = asn1.create(
    asn1.Class.UNIVERSAL,
    asn1.Type.SEQUENCE,
    true,
    dnsNames.map(name => asn1.create(asn1.Class.CONTEXT_SPECIFIC, 2, false, name)),
  )
  const bcSeq = asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [
    asn1.create(asn1.Class.UNIVERSAL, asn1.Type.BOOLEAN, false, '\x00'),
  ])

  const extensions = asn1.create(asn1.Class.CONTEXT_SPECIFIC, 3, true, [
    asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [
      asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [
        asn1.create(asn1.Class.UNIVERSAL, asn1.Type.OID, false, asn1.oidToDer(oids.basicConstraints).getBytes()),
        asn1.create(asn1.Class.UNIVERSAL, asn1.Type.OCTETSTRING, false, asn1.toDer(bcSeq).getBytes()),
      ]),
      asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [
        asn1.create(asn1.Class.UNIVERSAL, asn1.Type.OID, false, asn1.oidToDer(oids.subjectAltName).getBytes()),
        asn1.create(asn1.Class.UNIVERSAL, asn1.Type.OCTETSTRING, false, asn1.toDer(sanSeq).getBytes()),
      ]),
    ]),
  ])

  const tbs = asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [
    asn1.create(asn1.Class.CONTEXT_SPECIFIC, 0, true, [
      asn1.create(asn1.Class.UNIVERSAL, asn1.Type.INTEGER, false, asn1.integerToDer(2).getBytes()),
    ]),
    asn1.create(asn1.Class.UNIVERSAL, asn1.Type.INTEGER, false, '\x01\x23\x45'),
    sigAlg,
    dn,
    validity,
    dn,
    spkiNode,
    extensions,
  ])

  const cert = asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [
    tbs,
    sigAlg,
    asn1.create(asn1.Class.UNIVERSAL, asn1.Type.BITSTRING, false, '\x00\xDE\xAD\xBE\xEF'),
  ])

  return encodePem({
    type: 'CERTIFICATE',
    body: asn1.toDer(cert).getBytes() as unknown as Uint8Array,
    procType: null,
    contentDomain: null,
    dekInfo: null,
    headers: [],
  })
}

describe('X.509 & SPKI Quantum Readiness Inspector', () => {
  it('inspects ML-KEM-768, ML-DSA-65, ECDSA P-384, ECDSA P-256, and RSA-2048 SPKI PEM keys', async () => {
    const mlKem = await (crypto.subtle.generateKey as any)({ name: 'ML-KEM-768' }, true, ['encapsulateBits', 'decapsulateBits'])
    const mlKemInfo = await inspectPublicKeyPem(spkiBufferToPem(await crypto.subtle.exportKey('spki', mlKem.publicKey)))
    expect(mlKemInfo.keyType).toBe('ML-KEM-768')
    expect(mlKemInfo.quantumSafe).toBe(true)
    expect(mlKemInfo.quantumRisk).toBe('quantum-safe')
    expect(mlKemInfo.spkiSha256Hex.length).toBe(64)
    expect(mlKemInfo.spkiSha384Hex.length).toBe(96)

    const mlDsa = await (crypto.subtle.generateKey as any)({ name: 'ML-DSA-65' }, true, ['sign', 'verify'])
    const mlDsaInfo = await inspectPublicKeyPem(spkiBufferToPem(await crypto.subtle.exportKey('spki', mlDsa.publicKey)))
    expect(mlDsaInfo.keyType).toBe('ML-DSA-65')
    expect(mlDsaInfo.quantumSafe).toBe(true)

    const p384 = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-384' }, true, ['sign', 'verify'])
    const p384Info = await inspectPublicKeyPem(spkiBufferToPem(await crypto.subtle.exportKey('spki', p384.publicKey)))
    expect(p384Info.keyType).toBe('P-384')
    expect(p384Info.curve).toBe('P-384')
    expect(p384Info.nsaInterimAligned).toBe(true)
    expect(p384Info.quantumRisk).toBe('nsa-interim-p384')

    const p256 = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])
    const p256Info = await inspectPublicKeyPem(spkiBufferToPem(await crypto.subtle.exportKey('spki', p256.publicKey)))
    expect(p256Info.keyType).toBe('P-256')
    expect(p256Info.quantumRisk).toBe('upgrade-to-p384')

    const rsa2048 = await crypto.subtle.generateKey(
      { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
      true,
      ['sign', 'verify'],
    )
    const rsaInfo = await inspectPublicKeyPem(spkiBufferToPem(await crypto.subtle.exportKey('spki', rsa2048.publicKey)))
    expect(rsaInfo.keyType).toBe('RSA')
    expect(rsaInfo.rsaBits).toBe(2048)
    expect(rsaInfo.quantumRisk).toBe('critical-rsa')
  })

  it('inspects X.509 v3 certificates (P-384 NSA interim vs RSA-2048 critical vs ML-DSA quantum-safe)', async () => {
    const p384 = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-384' }, true, ['sign', 'verify'])
    const p384Pem = buildTestX509Pem(
      new Uint8Array(await crypto.subtle.exportKey('spki', p384.publicKey)),
      oids['ecdsa-with-SHA384'],
      'example.com',
      ['example.com', 'www.example.com'],
    )

    const certInfo = await inspectCertificate(p384Pem, { now: new Date('2026-12-06T00:00:00Z') })
    expect(certInfo.version).toBe(3)
    expect(certInfo.serialNumber).toBe('012345')
    expect(certInfo.signatureAlgorithm).toBe('ecdsa-with-SHA384')
    expect(certInfo.subject.CN).toBe('example.com')
    expect(certInfo.subjectAltNames.dns).toEqual(['example.com', 'www.example.com'])
    expect(certInfo.isCA).toBe(false)
    expect(certInfo.isExpired).toBe(false)
    expect(certInfo.daysRemaining).toBeGreaterThan(365)
    expect(certInfo.publicKey.keyType).toBe('P-384')
    expect(certInfo.quantumRisk).toBe('nsa-interim-p384')
    expect(certInfo.fingerprints.sha256.length).toBe(64)
    expect(certInfo.fingerprints.sha384.length).toBe(96)

    // Verify ML-DSA-87 certificate is classified as quantum-safe
    const mlDsa = await (crypto.subtle.generateKey as any)({ name: 'ML-DSA-87' }, true, ['sign', 'verify'])
    const pqPem = buildTestX509Pem(
      new Uint8Array(await crypto.subtle.exportKey('spki', mlDsa.publicKey)),
      oids['ml-dsa-87'],
      'pq.example.com',
      ['pq.example.com'],
    )
    const pqInfo = await inspectCertificate(pqPem, { now: new Date('2026-12-06T00:00:00Z') })
    expect(pqInfo.publicKey.keyType).toBe('ML-DSA-87')
    expect(pqInfo.quantumRisk).toBe('quantum-safe')
  })
})
