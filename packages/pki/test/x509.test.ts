import { describe, expect, it } from 'bun:test'
import {
  createCsr,
  createSelfSignedCertificate,
  inspectCertificate,
  issueCertificate,
  privateKeyFromPem,
  verifyCertificateChain,
  verifyCertificateSignature,
  verifyCsrSignature,
} from '../src'

describe('X.509 v3 Certificate & CSR generation (ECDSA P-384, ML-DSA, Ed25519)', () => {
  it('generates and cryptographically verifies an ECDSA P-384 (SHA-384) X.509 v3 certificate', async () => {
    const generated = await createSelfSignedCertificate({
      algorithm: 'ECDSA-P384',
      subject: {
        commonName: 'p384.example.com',
        organization: 'Stacks.js',
        country: 'US',
      },
      dnsNames: ['p384.example.com', '*.p384.example.com'],
      ipAddresses: ['127.0.0.1', '::1'],
      validityDays: 90,
    })

    expect(generated.certificatePem).toContain('-----BEGIN CERTIFICATE-----')
    expect(generated.privateKeyPem).toContain('-----BEGIN PRIVATE KEY-----')
    expect(await verifyCertificateSignature(generated.certificatePem)).toBe(true)

    const inspected = await inspectCertificate(generated.certificatePem)
    expect(inspected.version).toBe(3)
    expect(inspected.signatureAlgorithm).toBe('ecdsa-with-SHA384')
    expect(inspected.subject.CN).toBe('p384.example.com')
    expect(inspected.subject.O).toBe('Stacks.js')
    expect(inspected.subjectAltNames.dns).toEqual(['p384.example.com', '*.p384.example.com'])
    expect(inspected.subjectAltNames.ips).toEqual(['127.0.0.1', '0:0:0:0:0:0:0:1'])
    expect(inspected.publicKey.keyType).toBe('P-384')
    expect(inspected.quantumRisk).toBe('nsa-interim-p384')
    expect(inspected.isCA).toBe(false)
  })

  it('generates and verifies native post-quantum ML-DSA-65 and ML-DSA-87 X.509 v3 certificates', async () => {
    for (const alg of ['ML-DSA-65', 'ML-DSA-87'] as const) {
      const generated = await createSelfSignedCertificate({
        algorithm: alg,
        subject: { commonName: 'pq.example.com', organization: 'Stacks.js PQC' },
        dnsNames: ['pq.example.com'],
        isCA: true,
        pathLenConstraint: 0,
      })

      expect(await verifyCertificateSignature(generated.certificatePem)).toBe(true)

      const inspected = await inspectCertificate(generated.certificatePem)
      expect(inspected.publicKey.keyType).toBe(alg)
      expect(inspected.quantumRisk).toBe('quantum-safe')
      expect(inspected.isCA).toBe(true)
    }
  })

  it('generates and verifies an Ed25519 X.509 v3 certificate and rejects wrong issuer key', async () => {
    const certA = await createSelfSignedCertificate({
      algorithm: 'Ed25519',
      subject: { commonName: 'ed25519.example.com' },
    })
    const certB = await createSelfSignedCertificate({
      algorithm: 'Ed25519',
      subject: { commonName: 'other.example.com' },
    })

    expect(await verifyCertificateSignature(certA.certificatePem)).toBe(true)
    expect(await verifyCertificateSignature(certA.certificatePem, certB.publicKeyPem)).toBe(false)
  })

  it('generates PKCS#10 CSRs for ECDSA P-384 and ML-DSA-65', async () => {
    const p384Csr = await createCsr({
      algorithm: 'ECDSA-P384',
      subject: { commonName: 'csr-p384.example.com', organization: 'Stacks.js' },
      dnsNames: ['csr-p384.example.com', 'www.csr-p384.example.com'],
    })
    expect(p384Csr.csrPem).toContain('-----BEGIN CERTIFICATE REQUEST-----')
    expect(p384Csr.privateKeyPem).toContain('-----BEGIN PRIVATE KEY-----')

    const mlDsaCsr = await createCsr({
      algorithm: 'ML-DSA-65',
      subject: { commonName: 'csr-pqc.example.com' },
      dnsNames: ['csr-pqc.example.com'],
    })
    expect(mlDsaCsr.csrPem).toContain('-----BEGIN CERTIFICATE REQUEST-----')

    expect(await verifyCsrSignature(p384Csr.csrPem)).toBe(true)
    expect(await verifyCsrSignature(mlDsaCsr.csrPem)).toBe(true)

    // Tampered CSR signature must fail verification
    const lines = p384Csr.csrPem.split('\n')
    const mid = Math.floor(lines.length / 2)
    lines[mid] = lines[mid].replace(/^[A-Za-z0-9+/]/, ch => (ch === 'A' ? 'B' : 'A'))
    expect(await verifyCsrSignature(lines.join('\n'))).toBe(false)
  })

  it('issues CA-signed ECDSA P-384 and ML-DSA-65 chains and verifies them end-to-end', async () => {
    for (const alg of ['ECDSA-P384', 'ML-DSA-65'] as const) {
      const rootCa = await createSelfSignedCertificate({
        algorithm: alg,
        subject: { commonName: `Root CA (${alg})`, organization: 'Stacks.js' },
        isCA: true,
        pathLenConstraint: 1,
        validityDays: 3650,
      })

      const intermediateCa = await issueCertificate({
        algorithm: alg,
        subject: { commonName: `Intermediate CA (${alg})`, organization: 'Stacks.js' },
        issuerCertPem: rootCa.certificatePem,
        issuerPrivateKey: rootCa.keyPair.privateKey,
        isCA: true,
        pathLenConstraint: 0,
        validityDays: 1825,
      })

      const leaf = await issueCertificate({
        algorithm: alg,
        subject: { commonName: `app.${alg.toLowerCase()}.example.com` },
        dnsNames: [`app.${alg.toLowerCase()}.example.com`],
        issuerCertPem: intermediateCa.certificatePem,
        issuerPrivateKey: intermediateCa.keyPair.privateKey,
        validityDays: 90,
      })

      const chainRes = await verifyCertificateChain(
        leaf.certificatePem,
        [rootCa.certificatePem],
        { intermediates: [intermediateCa.certificatePem] },
      )
      expect(chainRes.valid).toBe(true)
      expect(chainRes.chainLength).toBe(3)

      // Untrusted root must fail
      const otherRoot = await createSelfSignedCertificate({
        algorithm: alg,
        subject: { commonName: 'Untrusted CA' },
        isCA: true,
      })
      const badChain = await verifyCertificateChain(
        leaf.certificatePem,
        [otherRoot.certificatePem],
        { intermediates: [intermediateCa.certificatePem] },
      )
      expect(badChain.valid).toBe(false)

      // Expired date must fail
      const futureDate = new Date(Date.now() + 200 * 24 * 60 * 60 * 1000)
      const expiredChain = await verifyCertificateChain(
        leaf.certificatePem,
        [rootCa.certificatePem],
        { intermediates: [intermediateCa.certificatePem], atDate: futureDate },
      )
      expect(expiredChain.valid).toBe(false)
    }
  })

  it('rejects non-CA issuer certs, malformed IP SANs, and empty PEM input', async () => {
    const leaf = await createSelfSignedCertificate({
      algorithm: 'ECDSA-P384',
      subject: { commonName: 'not-a-ca.example.com' },
      isCA: false,
    })

    await expect(
      issueCertificate({
        subject: { commonName: 'child.example.com' },
        issuerCertPem: leaf.certificatePem,
        issuerPrivateKey: leaf.keyPair.privateKey,
      }),
    ).rejects.toThrow()

    await expect(
      createSelfSignedCertificate({
        subject: { commonName: 'bad-ip.example.com' },
        ipAddresses: ['127.0.0.1abc'],
      }),
    ).rejects.toThrow()

    await expect(
      createSelfSignedCertificate({
        subject: { commonName: 'bad-ipv6.example.com' },
        ipAddresses: ['2001::db8::1'],
      }),
    ).rejects.toThrow()

    expect(() => privateKeyFromPem('')).toThrow()
  })
})
