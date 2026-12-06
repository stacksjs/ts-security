/**
 * X.509 Certificate & SPKI Public Key Inspector with Post-Quantum Readiness Auditing.
 *
 * Parses standard DER/PEM X.509 certificates and SubjectPublicKeyInfo (SPKI)
 * structures for classical (RSA, ECDSA P-256/P-384/P-521, Ed25519, X25519) and
 * NIST post-quantum (ML-KEM-512/768/1024, ML-DSA-44/65/87, SLH-DSA) algorithms.
 */

import type { Asn1Object } from 'ts-asn1'
import { asn1 } from 'ts-asn1'
import { oids } from 'ts-oids'
import { decode as decodePem } from 'ts-pem'
import { bytesToHex, createBuffer } from 'ts-security-utils'

export type DetectedKeyType =
  | 'ML-KEM-512'
  | 'ML-KEM-768'
  | 'ML-KEM-1024'
  | 'ML-DSA-44'
  | 'ML-DSA-65'
  | 'ML-DSA-87'
  | 'SLH-DSA'
  | 'P-384'
  | 'P-256'
  | 'P-521'
  | 'Ed25519'
  | 'Ed448'
  | 'X25519'
  | 'X448'
  | 'RSA'
  | 'unknown'

export type QuantumRiskLevel =
  | 'quantum-safe'
  | 'nsa-interim-p384'
  | 'upgrade-to-p384'
  | 'critical-rsa'

export interface PublicKeyInspection {
  algorithmOid: string
  algorithmName: string
  keyType: DetectedKeyType
  curve?: 'P-256' | 'P-384' | 'P-521'
  rsaBits?: number
  quantumSafe: boolean
  nsaInterimAligned: boolean
  quantumRisk: QuantumRiskLevel
  recommendation: string
  spkiSha256Hex: string
  spkiSha256Pin: string
  spkiSha384Hex: string
}

export interface CertificateInspection {
  version: number
  serialNumber: string
  signatureAlgorithmOid: string
  signatureAlgorithm: string
  issuer: Record<string, string>
  subject: Record<string, string>
  notBefore: Date
  notAfter: Date
  isExpired: boolean
  daysRemaining: number
  isCA: boolean
  subjectAltNames: {
    dns: string[]
    ips: string[]
  }
  publicKey: PublicKeyInspection
  fingerprints: {
    sha256: string
    sha384: string
  }
  quantumRisk: QuantumRiskLevel
  recommendation: string
}

const DN_SHORT_NAMES: Record<string, string> = {
  commonName: 'CN',
  organizationName: 'O',
  organizationalUnitName: 'OU',
  countryName: 'C',
  stateOrProvinceName: 'ST',
  localityName: 'L',
  emailAddress: 'E',
  serialNumber: 'SERIALNUMBER',
}

function binaryStringToUint8Array(bin: string): Uint8Array {
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i) & 0xFF
  }
  return out
}

async function digestBytes(bytes: Uint8Array, alg: 'SHA-256' | 'SHA-384'): Promise<Uint8Array> {
  const buf = await crypto.subtle.digest(alg, bytes as BufferSource)
  return new Uint8Array(buf)
}

function toHex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('hex')
}

function bitLengthOfPositiveDerInteger(rawBytes: string): number {
  let start = 0
  while (start < rawBytes.length && rawBytes.charCodeAt(start) === 0x00) {
    start++
  }
  if (start >= rawBytes.length) {
    return 0
  }
  const firstByte = rawBytes.charCodeAt(start) & 0xFF
  const leadingBits = Math.floor(Math.log2(firstByte)) + 1
  return (rawBytes.length - start - 1) * 8 + leadingBits
}

function parseAsn1Date(node: Asn1Object): Date {
  if (node.type === asn1.Type.UTCTIME) {
    return asn1.utcTimeToDate(node.value as string)
  }
  if (node.type === asn1.Type.GENERALIZEDTIME) {
    return asn1.generalizedTimeToDate(node.value as string)
  }
  throw new Error(`Unexpected ASN.1 time type: ${node.type}`)
}

function parseDistinguishedName(nameSeq: Asn1Object): Record<string, string> {
  const result: Record<string, string> = {}
  if (!Array.isArray(nameSeq.value)) {
    return result
  }
  for (const rdnSet of nameSeq.value as Asn1Object[]) {
    if (!Array.isArray(rdnSet.value)) continue
    for (const atv of rdnSet.value as Asn1Object[]) {
      if (!Array.isArray(atv.value) || atv.value.length < 2) continue
      const oid = asn1.derToOid(atv.value[0].value as string)
      const fullName = oids[oid] || oid
      const key = DN_SHORT_NAMES[fullName] || fullName
      const val = String(atv.value[1].value ?? '')
      result[key] = result[key] ? `${result[key]}, ${val}` : val
    }
  }
  return result
}

function formatIpBytes(raw: string): string {
  if (raw.length === 4) {
    return Array.from(raw, ch => ch.charCodeAt(0) & 0xFF).join('.')
  }
  if (raw.length === 16) {
    const parts: string[] = []
    for (let i = 0; i < 16; i += 2) {
      const group = ((raw.charCodeAt(i) & 0xFF) << 8) | (raw.charCodeAt(i + 1) & 0xFF)
      parts.push(group.toString(16))
    }
    return parts.join(':')
  }
  return bytesToHex(raw)
}

function evaluateKeyQuantumRisk(
  keyType: DetectedKeyType,
  rsaBits?: number,
): { quantumSafe: boolean, nsaInterimAligned: boolean, quantumRisk: QuantumRiskLevel, recommendation: string } {
  if (
    keyType === 'ML-KEM-512'
    || keyType === 'ML-KEM-768'
    || keyType === 'ML-KEM-1024'
    || keyType === 'ML-DSA-44'
    || keyType === 'ML-DSA-65'
    || keyType === 'ML-DSA-87'
    || keyType === 'SLH-DSA'
  ) {
    return {
      quantumSafe: true,
      nsaInterimAligned: true,
      quantumRisk: 'quantum-safe',
      recommendation: `${keyType} is NIST post-quantum standardized (CNSA 2.0 / FIPS 203-205).`,
    }
  }

  if (keyType === 'P-384' || keyType === 'P-521') {
    return {
      quantumSafe: false,
      nsaInterimAligned: true,
      quantumRisk: 'nsa-interim-p384',
      recommendation: `${keyType} aligns with NSA interim guidance for classical PKI today; pair with X25519MLKEM768 TLS 1.3 and plan migration to Merkle Tree Certificates / ML-DSA.`,
    }
  }

  if (keyType === 'P-256' || keyType === 'Ed25519' || keyType === 'Ed448' || keyType === 'X25519' || keyType === 'X448') {
    return {
      quantumSafe: false,
      nsaInterimAligned: false,
      quantumRisk: 'upgrade-to-p384',
      recommendation: `${keyType} is classical-only; upgrade TLS certificates to ECDSA P-384 (SHA-384) now and adopt ML-DSA-65/87 or X25519MLKEM768 for post-quantum security.`,
    }
  }

  const label = keyType === 'RSA' && rsaBits ? `RSA-${rsaBits}` : keyType
  return {
    quantumSafe: false,
    nsaInterimAligned: false,
    quantumRisk: 'critical-rsa',
    recommendation: `${label} is vulnerable to Shor's algorithm (Harvest-Now, Decrypt-Later) and deprecated by NIST IR 8547 / CNSA 2.0. Migrate to ECDSA P-384 for web TLS and ML-DSA-65/87 or X25519MLKEM768 for application cryptography.`,
  }
}

async function inspectSpkiNode(spkiNode: Asn1Object, spkiDerBytes: Uint8Array): Promise<PublicKeyInspection> {
  if (!Array.isArray(spkiNode.value) || spkiNode.value.length < 2) {
    throw new Error('Invalid SubjectPublicKeyInfo ASN.1 structure')
  }

  const algSeq = spkiNode.value[0] as Asn1Object
  const keyBitString = spkiNode.value[1] as Asn1Object
  if (!Array.isArray(algSeq.value) || algSeq.value.length < 1) {
    throw new Error('Invalid SubjectPublicKeyInfo AlgorithmIdentifier')
  }

  const algorithmOid = asn1.derToOid(algSeq.value[0].value as string)
  const algorithmName = oids[algorithmOid] || algorithmOid

  let keyType: DetectedKeyType = 'unknown'
  let curve: 'P-256' | 'P-384' | 'P-521' | undefined
  let rsaBits: number | undefined

  if (algorithmName === 'ml-kem-512') keyType = 'ML-KEM-512'
  else if (algorithmName === 'ml-kem-768') keyType = 'ML-KEM-768'
  else if (algorithmName === 'ml-kem-1024') keyType = 'ML-KEM-1024'
  else if (algorithmName === 'ml-dsa-44') keyType = 'ML-DSA-44'
  else if (algorithmName === 'ml-dsa-65') keyType = 'ML-DSA-65'
  else if (algorithmName === 'ml-dsa-87') keyType = 'ML-DSA-87'
  else if (algorithmName.startsWith('slh-dsa-')) keyType = 'SLH-DSA'
  else if (algorithmName === 'EdDSA25519') keyType = 'Ed25519'
  else if (algorithmName === 'Ed448') keyType = 'Ed448'
  else if (algorithmName === 'X25519') keyType = 'X25519'
  else if (algorithmName === 'X448') keyType = 'X448'
  else if (algorithmName === 'ecPublicKey') {
    if (algSeq.value.length >= 2 && algSeq.value[1].type === asn1.Type.OID) {
      const curveOid = asn1.derToOid(algSeq.value[1].value as string)
      const curveName = oids[curveOid] || curveOid
      if (curveName === 'prime256v1') {
        keyType = 'P-256'
        curve = 'P-256'
      }
      else if (curveName === 'secp384r1') {
        keyType = 'P-384'
        curve = 'P-384'
      }
      else if (curveName === 'secp521r1') {
        keyType = 'P-521'
        curve = 'P-521'
      }
    }
  }
  else if (algorithmName === 'rsaEncryption') {
    keyType = 'RSA'
    const rawBits = (keyBitString.bitStringContents ?? keyBitString.value) as string
    if (typeof rawBits === 'string' && rawBits.length > 1) {
      // Strip leading unused-bits byte (0x00) before parsing RSAPublicKey SEQUENCE
      const innerDer = rawBits.charCodeAt(0) === 0 ? rawBits.slice(1) : rawBits
      const rsaSeq = asn1.fromDer(innerDer, { decodeBitStrings: false })
      if (Array.isArray(rsaSeq.value) && rsaSeq.value.length >= 1) {
        rsaBits = bitLengthOfPositiveDerInteger(rsaSeq.value[0].value as string)
      }
    }
  }

  const [sha256Digest, sha384Digest] = await Promise.all([
    digestBytes(spkiDerBytes, 'SHA-256'),
    digestBytes(spkiDerBytes, 'SHA-384'),
  ])

  const assessment = evaluateKeyQuantumRisk(keyType, rsaBits)

  return {
    algorithmOid,
    algorithmName,
    keyType,
    ...(curve ? { curve } : {}),
    ...(rsaBits !== undefined ? { rsaBits } : {}),
    ...assessment,
    spkiSha256Hex: toHex(sha256Digest),
    spkiSha256Pin: Buffer.from(sha256Digest).toString('base64'),
    spkiSha384Hex: toHex(sha384Digest),
  }
}

/**
 * Inspect a PEM-encoded SPKI public key (`-----BEGIN PUBLIC KEY-----`) and
 * report its algorithm, curve/bit-length, SPKI pin fingerprints, and
 * post-quantum readiness status.
 */
export async function inspectPublicKeyPem(pemString: string): Promise<PublicKeyInspection> {
  const messages = decodePem(pemString)
  const msg = messages[0]
  if (msg.type !== 'PUBLIC KEY') {
    throw new Error(`Expected "PUBLIC KEY" PEM block, received "${msg.type}"`)
  }
  const bodyStr = msg.body as unknown as string
  const derBytes = binaryStringToUint8Array(bodyStr)
  const spkiNode = asn1.fromDer(createBuffer(bodyStr), { decodeBitStrings: false })
  return await inspectSpkiNode(spkiNode, derBytes)
}

/**
 * Inspect an X.509 certificate (PEM string or DER Uint8Array), extracting
 * metadata, SANs, expiry, fingerprints, key details, and a post-quantum
 * readiness assessment.
 */
export async function inspectCertificate(
  pemOrDer: string | Uint8Array,
  options?: { now?: Date },
): Promise<CertificateInspection> {
  let derBytes: Uint8Array
  let derString: string

  if (typeof pemOrDer === 'string') {
    const messages = decodePem(pemOrDer)
    const certMsg = messages.find(m => m.type === 'CERTIFICATE') ?? messages[0]
    if (certMsg.type !== 'CERTIFICATE') {
      throw new Error(`Expected "CERTIFICATE" PEM block, received "${certMsg.type}"`)
    }
    derString = certMsg.body as unknown as string
    derBytes = binaryStringToUint8Array(derString)
  }
  else {
    derBytes = pemOrDer
    derString = createBuffer(pemOrDer).bytes()
  }

  const root = asn1.fromDer(derString, { decodeBitStrings: false })
  if (!Array.isArray(root.value) || root.value.length < 3) {
    throw new Error('Invalid X.509 Certificate ASN.1 structure')
  }

  const tbs = root.value[0] as Asn1Object
  const sigAlgNode = root.value[1] as Asn1Object
  if (!Array.isArray(tbs.value) || !Array.isArray(sigAlgNode.value) || sigAlgNode.value.length < 1) {
    throw new Error('Invalid X.509 TBSCertificate or signatureAlgorithm')
  }

  let idx = 0
  let version = 1
  const first = tbs.value[0] as Asn1Object
  if (first.tagClass === asn1.Class.CONTEXT_SPECIFIC && first.type === 0 && Array.isArray(first.value)) {
    version = asn1.derToInteger(first.value[0].value as string) + 1
    idx = 1
  }

  const serialNode = tbs.value[idx++] as Asn1Object
  // skip tbs signature alg (idx++) — outer signatureAlgorithm is canonical
  idx++
  const issuerNode = tbs.value[idx++] as Asn1Object
  const validityNode = tbs.value[idx++] as Asn1Object
  const subjectNode = tbs.value[idx++] as Asn1Object
  const spkiNode = tbs.value[idx++] as Asn1Object

  const signatureAlgorithmOid = asn1.derToOid(sigAlgNode.value[0].value as string)
  const signatureAlgorithm = oids[signatureAlgorithmOid] || signatureAlgorithmOid

  const notBefore = parseAsn1Date(validityNode.value[0] as Asn1Object)
  const notAfter = parseAsn1Date(validityNode.value[1] as Asn1Object)
  const now = options?.now ?? new Date()
  const isExpired = now > notAfter || now < notBefore
  const daysRemaining = Math.floor((notAfter.getTime() - now.getTime()) / (1000 * 60 * 60 * 24))

  // Parse optional v3 extensions ([3] EXPLICIT SEQUENCE OF Extension)
  let isCA = false
  const dns: string[] = []
  const ips: string[] = []

  for (let i = idx; i < tbs.value.length; i++) {
    const field = tbs.value[i] as Asn1Object
    if (field.tagClass === asn1.Class.CONTEXT_SPECIFIC && field.type === 3 && Array.isArray(field.value)) {
      const extSeq = field.value[0] as Asn1Object
      if (!Array.isArray(extSeq?.value)) continue
      for (const ext of extSeq.value as Asn1Object[]) {
        if (!Array.isArray(ext.value) || ext.value.length < 2) continue
        const extOid = asn1.derToOid(ext.value[0].value as string)
        const extValNode = ext.value[ext.value.length - 1] as Asn1Object
        if (extValNode.type !== asn1.Type.OCTETSTRING) continue

        if (extOid === oids.basicConstraints) {
          const bc = asn1.fromDer(extValNode.value as string, { decodeBitStrings: false })
          if (Array.isArray(bc.value) && bc.value.length > 0 && bc.value[0].type === asn1.Type.BOOLEAN) {
            isCA = (bc.value[0].value as string).charCodeAt(0) !== 0
          }
        }
        else if (extOid === oids.subjectAltName) {
          const san = asn1.fromDer(extValNode.value as string, { decodeBitStrings: false })
          if (Array.isArray(san.value)) {
            for (const gn of san.value as Asn1Object[]) {
              if (gn.tagClass === asn1.Class.CONTEXT_SPECIFIC && gn.type === 2) {
                dns.push(gn.value as string)
              }
              else if (gn.tagClass === asn1.Class.CONTEXT_SPECIFIC && gn.type === 7) {
                ips.push(formatIpBytes(gn.value as string))
              }
            }
          }
        }
      }
    }
  }

  const spkiDerBytes = binaryStringToUint8Array(asn1.toDer(spkiNode).getBytes())
  const [publicKey, certSha256, certSha384] = await Promise.all([
    inspectSpkiNode(spkiNode, spkiDerBytes),
    digestBytes(derBytes, 'SHA-256'),
    digestBytes(derBytes, 'SHA-384'),
  ])

  return {
    version,
    serialNumber: bytesToHex(serialNode.value as string),
    signatureAlgorithmOid,
    signatureAlgorithm,
    issuer: parseDistinguishedName(issuerNode),
    subject: parseDistinguishedName(subjectNode),
    notBefore,
    notAfter,
    isExpired,
    daysRemaining,
    isCA,
    subjectAltNames: { dns, ips },
    publicKey,
    fingerprints: {
      sha256: toHex(certSha256),
      sha384: toHex(certSha384),
    },
    quantumRisk: publicKey.quantumRisk,
    recommendation: publicKey.recommendation,
  }
}
