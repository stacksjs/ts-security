/**
 * Modern & Post-Quantum X.509 v3 Certificate and PKCS#10 CSR Generation & Verification.
 *
 * Supports:
 * - `ECDSA-P384` (NSA Cyber interim guidance: secp384r1 + ecdsa-with-SHA384)
 * - `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` (NIST FIPS 204 native post-quantum X.509)
 * - `Ed25519` (RFC 8410)
 */

import type { Asn1Object } from 'ts-asn1'
import { asn1 } from 'ts-asn1'
import { oids } from 'ts-oids'
import { decode as decodePem } from 'ts-pem'
import { bytesToHex, createBuffer } from 'ts-security-utils'

export type X509Algorithm = 'ECDSA-P384' | 'ML-DSA-44' | 'ML-DSA-65' | 'ML-DSA-87' | 'Ed25519'

export interface DistinguishedNameInput {
  commonName: string
  organization?: string
  organizationalUnit?: string
  country?: string
  state?: string
  locality?: string
}

export interface CreateCertificateOptions {
  /** Key and signature algorithm (default: 'ECDSA-P384' for NSA interim web TLS). */
  algorithm?: X509Algorithm
  /** Subject distinguished name (also used as issuer for self-signed certs). */
  subject: DistinguishedNameInput
  /** Optional existing CryptoKeyPair matching `algorithm`. Generated if omitted. */
  keyPair?: CryptoKeyPair
  /** Certificate lifetime in days (default: 90 for short-lived crypto-agility). */
  validityDays?: number
  /** Optional start date (default: now). */
  notBefore?: Date
  /** Subject Alternative Name DNS entries (e.g. ['example.com', '*.example.com']). */
  dnsNames?: string[]
  /** Subject Alternative Name IP addresses (IPv4 or IPv6, e.g. ['127.0.0.1', '::1']). */
  ipAddresses?: string[]
  /** Set true to issue a CA certificate (BasicConstraints cA=true). Default: false. */
  isCA?: boolean
  /** Optional pathLenConstraint when isCA is true. */
  pathLenConstraint?: number
}

export interface GeneratedCertificate {
  algorithm: X509Algorithm
  serialNumber: string
  certificatePem: string
  privateKeyPem: string
  publicKeyPem: string
  keyPair: CryptoKeyPair
}

export interface CreateCsrOptions {
  /** Key and signature algorithm (default: 'ECDSA-P384'). */
  algorithm?: X509Algorithm
  /** Subject distinguished name. */
  subject: DistinguishedNameInput
  /** Optional existing CryptoKeyPair matching `algorithm`. Generated if omitted. */
  keyPair?: CryptoKeyPair
  /** Subject Alternative Name DNS entries requested in the CSR. */
  dnsNames?: string[]
  /** Subject Alternative Name IP addresses requested in the CSR. */
  ipAddresses?: string[]
}

export interface GeneratedCsr {
  algorithm: X509Algorithm
  csrPem: string
  privateKeyPem: string
  publicKeyPem: string
  keyPair: CryptoKeyPair
}

function uint8ToBinaryString(bytes: Uint8Array): string {
  let out = ''
  const chunk = 0x8000
  for (let i = 0; i < bytes.length; i += chunk) {
    out += String.fromCharCode.apply(null, Array.from(bytes.subarray(i, i + chunk)))
  }
  return out
}

function binaryStringToUint8(bin: string): Uint8Array {
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i) & 0xFF
  }
  return out
}

function formatPem(der: Uint8Array, label: string): string {
  const b64 = Buffer.from(der).toString('base64')
  const lines = b64.match(/.{1,64}/g) ?? []
  return `-----BEGIN ${label}-----\n${lines.join('\n')}\n-----END ${label}-----\n`
}

function minimallyEncodeUnsignedInteger(bytes: Uint8Array): string {
  let start = 0
  while (start < bytes.length - 1 && bytes[start] === 0) {
    start++
  }
  const trimmed = bytes.subarray(start)
  if (trimmed[0] & 0x80) {
    const padded = new Uint8Array(trimmed.length + 1)
    padded[0] = 0x00
    padded.set(trimmed, 1)
    return uint8ToBinaryString(padded)
  }
  return uint8ToBinaryString(trimmed)
}

/**
 * Convert WebCrypto IEEE P1363 ECDSA signature (r || s) into ASN.1 DER
 * `Ecdsa-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }` required by X.509/CSR.
 */
function p1363ToDerSignature(raw: Uint8Array, coordLen: number): Uint8Array {
  if (raw.length !== coordLen * 2) {
    throw new Error(`Expected ${coordLen * 2}-byte IEEE P1363 ECDSA signature, got ${raw.length}`)
  }
  const r = minimallyEncodeUnsignedInteger(raw.subarray(0, coordLen))
  const s = minimallyEncodeUnsignedInteger(raw.subarray(coordLen))
  const seq = asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [
    asn1.create(asn1.Class.UNIVERSAL, asn1.Type.INTEGER, false, r),
    asn1.create(asn1.Class.UNIVERSAL, asn1.Type.INTEGER, false, s),
  ])
  return binaryStringToUint8(asn1.toDer(seq).getBytes())
}

function derIntToFixedUnsigned(rawStr: string, coordLen: number): Uint8Array {
  const bytes = binaryStringToUint8(rawStr)
  let start = 0
  while (start < bytes.length && bytes[start] === 0x00) {
    start++
  }
  const significant = bytes.subarray(start)
  if (significant.length > coordLen) {
    throw new Error('ECDSA signature integer exceeds curve coordinate size')
  }
  const out = new Uint8Array(coordLen)
  out.set(significant, coordLen - significant.length)
  return out
}

function derToP1363Signature(der: Uint8Array, coordLen: number): Uint8Array {
  const seq = asn1.fromDer(der, { decodeBitStrings: false })
  if (!Array.isArray(seq.value) || seq.value.length !== 2) {
    throw new Error('Invalid DER ECDSA signature structure')
  }
  const r = derIntToFixedUnsigned(seq.value[0].value as string, coordLen)
  const s = derIntToFixedUnsigned(seq.value[1].value as string, coordLen)
  const out = new Uint8Array(coordLen * 2)
  out.set(r, 0)
  out.set(s, coordLen)
  return out
}

function parseIpAddressBytes(ip: string): Uint8Array {
  if (ip.includes('.')) {
    const parts = ip.split('.').map(p => Number.parseInt(p, 10))
    if (parts.length !== 4 || parts.some(n => Number.isNaN(n) || n < 0 || n > 255)) {
      throw new Error(`Invalid IPv4 address: ${ip}`)
    }
    return new Uint8Array(parts)
  }
  // IPv6 parser supporting :: compression
  const [leftRaw, rightRaw] = ip.split('::')
  const left = leftRaw ? leftRaw.split(':').filter(Boolean) : []
  const right = rightRaw !== undefined ? rightRaw.split(':').filter(Boolean) : []
  const missing = rightRaw !== undefined ? 8 - (left.length + right.length) : 0
  if (missing < 0 || (rightRaw === undefined && left.length !== 8)) {
    throw new Error(`Invalid IPv6 address: ${ip}`)
  }
  const groups = [...left, ...Array.from({ length: missing }, () => '0'), ...right]
  const out = new Uint8Array(16)
  for (let i = 0; i < 8; i++) {
    const val = Number.parseInt(groups[i], 16)
    if (Number.isNaN(val) || val < 0 || val > 0xFFFF) {
      throw new Error(`Invalid IPv6 address: ${ip}`)
    }
    out[i * 2] = (val >>> 8) & 0xFF
    out[i * 2 + 1] = val & 0xFF
  }
  return out
}

function encodeAsn1Time(date: Date): Asn1Object {
  const year = date.getUTCFullYear()
  if (year >= 1950 && year <= 2049) {
    return asn1.create(asn1.Class.UNIVERSAL, asn1.Type.UTCTIME, false, asn1.dateToUtcTime(date))
  }
  return asn1.create(asn1.Class.UNIVERSAL, asn1.Type.GENERALIZEDTIME, false, asn1.dateToGeneralizedTime(date))
}

function buildDistinguishedName(input: DistinguishedNameInput): Asn1Object {
  const entries: [string, string, number][] = []
  if (input.country) entries.push([oids.countryName, input.country, asn1.Type.PRINTABLESTRING])
  if (input.state) entries.push([oids.stateOrProvinceName, input.state, asn1.Type.UTF8])
  if (input.locality) entries.push([oids.localityName, input.locality, asn1.Type.UTF8])
  if (input.organization) entries.push([oids.organizationName, input.organization, asn1.Type.UTF8])
  if (input.organizationalUnit) entries.push([oids.organizationalUnitName, input.organizationalUnit, asn1.Type.UTF8])
  entries.push([oids.commonName, input.commonName, asn1.Type.UTF8])

  return asn1.create(
    asn1.Class.UNIVERSAL,
    asn1.Type.SEQUENCE,
    true,
    entries.map(([oid, val, strType]) =>
      asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SET, true, [
        asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [
          asn1.create(asn1.Class.UNIVERSAL, asn1.Type.OID, false, asn1.oidToDer(oid).getBytes()),
          asn1.create(asn1.Class.UNIVERSAL, strType, false, uint8ToBinaryString(new TextEncoder().encode(val))),
        ]),
      ]),
    ),
  )
}

function buildSanExtension(dnsNames?: string[], ipAddresses?: string[]): Asn1Object | null {
  const generalNames: Asn1Object[] = []
  for (const dns of dnsNames ?? []) {
    generalNames.push(asn1.create(asn1.Class.CONTEXT_SPECIFIC, 2, false, dns))
  }
  for (const ip of ipAddresses ?? []) {
    generalNames.push(asn1.create(asn1.Class.CONTEXT_SPECIFIC, 7, false, uint8ToBinaryString(parseIpAddressBytes(ip))))
  }
  if (generalNames.length === 0) {
    return null
  }
  const sanSeq = asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, generalNames)
  return asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [
    asn1.create(asn1.Class.UNIVERSAL, asn1.Type.OID, false, asn1.oidToDer(oids.subjectAltName).getBytes()),
    asn1.create(asn1.Class.UNIVERSAL, asn1.Type.OCTETSTRING, false, asn1.toDer(sanSeq).getBytes()),
  ])
}

function signatureAlgorithmOidFor(algorithm: X509Algorithm): string {
  switch (algorithm) {
    case 'ECDSA-P384': return oids['ecdsa-with-SHA384']
    case 'ML-DSA-44': return oids['ml-dsa-44']
    case 'ML-DSA-65': return oids['ml-dsa-65']
    case 'ML-DSA-87': return oids['ml-dsa-87']
    case 'Ed25519': return oids.EdDSA25519
  }
}

async function generateSigningKeyPair(algorithm: X509Algorithm): Promise<CryptoKeyPair> {
  if (algorithm === 'ECDSA-P384') {
    return await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-384' }, true, ['sign', 'verify'])
  }
  if (algorithm === 'Ed25519') {
    return await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']) as CryptoKeyPair
  }
  return await (crypto.subtle.generateKey as any)({ name: algorithm }, true, ['sign', 'verify']) as CryptoKeyPair
}

async function signTbs(tbsDer: Uint8Array, privateKey: CryptoKey, algorithm: X509Algorithm): Promise<Uint8Array> {
  if (algorithm === 'ECDSA-P384') {
    const raw = new Uint8Array(
      await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-384' }, privateKey, tbsDer as BufferSource),
    )
    return p1363ToDerSignature(raw, 48)
  }
  if (algorithm === 'Ed25519') {
    return new Uint8Array(
      await crypto.subtle.sign({ name: 'Ed25519' }, privateKey, tbsDer as BufferSource),
    )
  }
  return new Uint8Array(
    await crypto.subtle.sign({ name: algorithm }, privateKey, tbsDer as BufferSource),
  )
}

/**
 * Generate a standards-compliant X.509 v3 self-signed certificate using
 * `ECDSA-P384` (NSA interim default), `ML-DSA-44/65/87` (FIPS 204 native PQC),
 * or `Ed25519`.
 */
export async function createSelfSignedCertificate(
  options: CreateCertificateOptions,
): Promise<GeneratedCertificate> {
  const algorithm: X509Algorithm = options.algorithm ?? 'ECDSA-P384'
  const keyPair = options.keyPair ?? await generateSigningKeyPair(algorithm)
  const validityDays = options.validityDays ?? 90
  const notBefore = options.notBefore ?? new Date()
  const notAfter = new Date(notBefore.getTime() + validityDays * 24 * 60 * 60 * 1000)

  // RFC 5280 §4.1.2.2: positive random serial number (<= 20 octets, high bit 0)
  const serialBytes = crypto.getRandomValues(new Uint8Array(16))
  serialBytes[0] = (serialBytes[0] & 0x7F) | 0x01
  const serialBin = uint8ToBinaryString(serialBytes)

  const spkiDer = new Uint8Array(await crypto.subtle.exportKey('spki', keyPair.publicKey))
  const pkcs8Der = new Uint8Array(await crypto.subtle.exportKey('pkcs8', keyPair.privateKey))
  const spkiNode = asn1.fromDer(spkiDer, { decodeBitStrings: false })

  // RFC 7093 truncated SHA-256 SubjectKeyIdentifier from SPKI BIT STRING
  const spkiBitStr = (spkiNode.value[1].bitStringContents ?? spkiNode.value[1].value) as string
  const spkiRawKey = binaryStringToUint8(spkiBitStr.charCodeAt(0) === 0 ? spkiBitStr.slice(1) : spkiBitStr)
  const skiHash = new Uint8Array(await crypto.subtle.digest('SHA-256', spkiRawKey as BufferSource)).subarray(0, 20)

  const sigAlgOid = signatureAlgorithmOidFor(algorithm)
  // Per RFC 5758 / RFC 8410 / LAMPS ML-DSA: AlgorithmIdentifier parameters MUST be omitted
  const sigAlgSeq = asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [
    asn1.create(asn1.Class.UNIVERSAL, asn1.Type.OID, false, asn1.oidToDer(sigAlgOid).getBytes()),
  ])

  const dn = buildDistinguishedName(options.subject)
  const isCA = options.isCA === true

  // Extensions
  const extensions: Asn1Object[] = []

  // BasicConstraints (critical)
  const bcChildren: Asn1Object[] = []
  if (isCA) {
    bcChildren.push(asn1.create(asn1.Class.UNIVERSAL, asn1.Type.BOOLEAN, false, '\xFF'))
    if (options.pathLenConstraint !== undefined) {
      bcChildren.push(
        asn1.create(asn1.Class.UNIVERSAL, asn1.Type.INTEGER, false, asn1.integerToDer(options.pathLenConstraint).getBytes()),
      )
    }
  }
  const bcSeq = asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, bcChildren)
  extensions.push(asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [
    asn1.create(asn1.Class.UNIVERSAL, asn1.Type.OID, false, asn1.oidToDer(oids.basicConstraints).getBytes()),
    asn1.create(asn1.Class.UNIVERSAL, asn1.Type.BOOLEAN, false, '\xFF'),
    asn1.create(asn1.Class.UNIVERSAL, asn1.Type.OCTETSTRING, false, asn1.toDer(bcSeq).getBytes()),
  ]))

  // KeyUsage (critical): digitalSignature (bit 0 = 0x80) for leaf; keyCertSign (bit 5 = 0x04) + cRLSign (bit 6 = 0x02) for CA
  const kuByte = isCA ? 0x06 : 0x80
  const kuUnused = isCA ? 1 : 7
  const kuBitStr = asn1.create(
    asn1.Class.UNIVERSAL,
    asn1.Type.BITSTRING,
    false,
    String.fromCharCode(kuUnused, kuByte),
  )
  extensions.push(asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [
    asn1.create(asn1.Class.UNIVERSAL, asn1.Type.OID, false, asn1.oidToDer(oids.keyUsage).getBytes()),
    asn1.create(asn1.Class.UNIVERSAL, asn1.Type.BOOLEAN, false, '\xFF'),
    asn1.create(asn1.Class.UNIVERSAL, asn1.Type.OCTETSTRING, false, asn1.toDer(kuBitStr).getBytes()),
  ]))

  // ExtendedKeyUsage for end-entity certificates (serverAuth + clientAuth)
  if (!isCA) {
    const ekuSeq = asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [
      asn1.create(asn1.Class.UNIVERSAL, asn1.Type.OID, false, asn1.oidToDer(oids.serverAuth).getBytes()),
      asn1.create(asn1.Class.UNIVERSAL, asn1.Type.OID, false, asn1.oidToDer(oids.clientAuth).getBytes()),
    ])
    extensions.push(asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [
      asn1.create(asn1.Class.UNIVERSAL, asn1.Type.OID, false, asn1.oidToDer(oids.extKeyUsage).getBytes()),
      asn1.create(asn1.Class.UNIVERSAL, asn1.Type.OCTETSTRING, false, asn1.toDer(ekuSeq).getBytes()),
    ]))
  }

  // SubjectKeyIdentifier
  const skiOctet = asn1.create(asn1.Class.UNIVERSAL, asn1.Type.OCTETSTRING, false, uint8ToBinaryString(skiHash))
  extensions.push(asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [
    asn1.create(asn1.Class.UNIVERSAL, asn1.Type.OID, false, asn1.oidToDer(oids.subjectKeyIdentifier).getBytes()),
    asn1.create(asn1.Class.UNIVERSAL, asn1.Type.OCTETSTRING, false, asn1.toDer(skiOctet).getBytes()),
  ]))

  // SubjectAltName
  const sanExt = buildSanExtension(options.dnsNames, options.ipAddresses)
  if (sanExt) {
    extensions.push(sanExt)
  }

  const tbs = asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [
    asn1.create(asn1.Class.CONTEXT_SPECIFIC, 0, true, [
      asn1.create(asn1.Class.UNIVERSAL, asn1.Type.INTEGER, false, asn1.integerToDer(2).getBytes()),
    ]),
    asn1.create(asn1.Class.UNIVERSAL, asn1.Type.INTEGER, false, serialBin),
    sigAlgSeq,
    dn,
    asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [
      encodeAsn1Time(notBefore),
      encodeAsn1Time(notAfter),
    ]),
    dn,
    spkiNode,
    asn1.create(asn1.Class.CONTEXT_SPECIFIC, 3, true, [
      asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, extensions),
    ]),
  ])

  const tbsDer = binaryStringToUint8(asn1.toDer(tbs).getBytes())
  const signature = await signTbs(tbsDer, keyPair.privateKey, algorithm)

  const cert = asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [
    tbs,
    sigAlgSeq,
    asn1.create(asn1.Class.UNIVERSAL, asn1.Type.BITSTRING, false, `\x00${uint8ToBinaryString(signature)}`),
  ])

  const certDer = binaryStringToUint8(asn1.toDer(cert).getBytes())

  return {
    algorithm,
    serialNumber: bytesToHex(serialBin),
    certificatePem: formatPem(certDer, 'CERTIFICATE'),
    privateKeyPem: formatPem(pkcs8Der, 'PRIVATE KEY'),
    publicKeyPem: formatPem(spkiDer, 'PUBLIC KEY'),
    keyPair,
  }
}

/**
 * Generate a PKCS#10 Certificate Signing Request (CSR) using `ECDSA-P384`
 * (NSA interim guidance), `ML-DSA-44/65/87` (FIPS 204), or `Ed25519`.
 */
export async function createCsr(options: CreateCsrOptions): Promise<GeneratedCsr> {
  const algorithm: X509Algorithm = options.algorithm ?? 'ECDSA-P384'
  const keyPair = options.keyPair ?? await generateSigningKeyPair(algorithm)

  const spkiDer = new Uint8Array(await crypto.subtle.exportKey('spki', keyPair.publicKey))
  const pkcs8Der = new Uint8Array(await crypto.subtle.exportKey('pkcs8', keyPair.privateKey))
  const spkiNode = asn1.fromDer(spkiDer, { decodeBitStrings: false })

  const attrs: Asn1Object[] = []
  const sanExt = buildSanExtension(options.dnsNames, options.ipAddresses)
  if (sanExt) {
    attrs.push(asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [
      asn1.create(asn1.Class.UNIVERSAL, asn1.Type.OID, false, asn1.oidToDer(oids.extensionRequest).getBytes()),
      asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SET, true, [
        asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [sanExt]),
      ]),
    ]))
  }

  const cri = asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [
    asn1.create(asn1.Class.UNIVERSAL, asn1.Type.INTEGER, false, asn1.integerToDer(0).getBytes()),
    buildDistinguishedName(options.subject),
    spkiNode,
    asn1.create(asn1.Class.CONTEXT_SPECIFIC, 0, true, attrs),
  ])

  const criDer = binaryStringToUint8(asn1.toDer(cri).getBytes())
  const signature = await signTbs(criDer, keyPair.privateKey, algorithm)

  const sigAlgOid = signatureAlgorithmOidFor(algorithm)
  const sigAlgSeq = asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [
    asn1.create(asn1.Class.UNIVERSAL, asn1.Type.OID, false, asn1.oidToDer(sigAlgOid).getBytes()),
  ])

  const csr = asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SEQUENCE, true, [
    cri,
    sigAlgSeq,
    asn1.create(asn1.Class.UNIVERSAL, asn1.Type.BITSTRING, false, `\x00${uint8ToBinaryString(signature)}`),
  ])

  const csrDer = binaryStringToUint8(asn1.toDer(csr).getBytes())

  return {
    algorithm,
    csrPem: formatPem(csrDer, 'CERTIFICATE REQUEST'),
    privateKeyPem: formatPem(pkcs8Der, 'PRIVATE KEY'),
    publicKeyPem: formatPem(spkiDer, 'PUBLIC KEY'),
    keyPair,
  }
}

function extractSpkiDerFromCert(certDer: Uint8Array): Uint8Array {
  const root = asn1.fromDer(certDer, { decodeBitStrings: false })
  const tbs = root.value[0] as Asn1Object
  let idx = 0
  const first = tbs.value[0] as Asn1Object
  if (first.tagClass === asn1.Class.CONTEXT_SPECIFIC && first.type === 0) {
    idx = 1
  }
  // serial(0), sigAlg(1), issuer(2), validity(3), subject(4), spki(5)
  const spkiNode = tbs.value[idx + 5] as Asn1Object
  return binaryStringToUint8(asn1.toDer(spkiNode).getBytes())
}

async function importVerifyKeyFromSpki(spkiDer: Uint8Array, sigAlgName: string): Promise<{ key: CryptoKey, verifyAlg: AlgorithmIdentifier | EcdsaParams, ecCoordLen?: number }> {
  if (sigAlgName === 'ecdsa-with-SHA256') {
    const key = await crypto.subtle.importKey('spki', spkiDer as BufferSource, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify'])
    return { key, verifyAlg: { name: 'ECDSA', hash: 'SHA-256' }, ecCoordLen: 32 }
  }
  if (sigAlgName === 'ecdsa-with-SHA384') {
    const key = await crypto.subtle.importKey('spki', spkiDer as BufferSource, { name: 'ECDSA', namedCurve: 'P-384' }, false, ['verify'])
    return { key, verifyAlg: { name: 'ECDSA', hash: 'SHA-384' }, ecCoordLen: 48 }
  }
  if (sigAlgName === 'ecdsa-with-SHA512') {
    const key = await crypto.subtle.importKey('spki', spkiDer as BufferSource, { name: 'ECDSA', namedCurve: 'P-521' }, false, ['verify'])
    return { key, verifyAlg: { name: 'ECDSA', hash: 'SHA-512' }, ecCoordLen: 66 }
  }
  if (sigAlgName === 'ml-dsa-44' || sigAlgName === 'ml-dsa-65' || sigAlgName === 'ml-dsa-87') {
    const algName = sigAlgName.toUpperCase()
    const key = await (crypto.subtle.importKey as any)('spki', spkiDer as BufferSource, { name: algName }, false, ['verify']) as CryptoKey
    return { key, verifyAlg: { name: algName } }
  }
  if (sigAlgName === 'EdDSA25519') {
    const key = await crypto.subtle.importKey('spki', spkiDer as BufferSource, { name: 'Ed25519' }, false, ['verify'])
    return { key, verifyAlg: { name: 'Ed25519' } }
  }
  throw new Error(`Unsupported X.509 signature verification algorithm: ${sigAlgName}`)
}

/**
 * Cryptographically verify an X.509 certificate's signature against an issuer
 * public key / issuer certificate (or self-verify if omitted).
 * Supports ECDSA (P-256/P-384/P-521), ML-DSA-44/65/87, and Ed25519.
 */
export async function verifyCertificateSignature(
  certPemOrDer: string | Uint8Array,
  issuerKeyOrCert?: string | CryptoKey,
): Promise<boolean> {
  const certDer = typeof certPemOrDer === 'string'
    ? binaryStringToUint8(decodePem(certPemOrDer)[0].body as unknown as string)
    : certPemOrDer

  const root = asn1.fromDer(createBuffer(certDer), { decodeBitStrings: false })
  if (!Array.isArray(root.value) || root.value.length < 3) {
    return false
  }

  const tbsNode = root.value[0] as Asn1Object
  const sigAlgNode = root.value[1] as Asn1Object
  const sigBitString = root.value[2] as Asn1Object

  const tbsDer = binaryStringToUint8(asn1.toDer(tbsNode).getBytes())
  const sigAlgOid = asn1.derToOid(sigAlgNode.value[0].value as string)
  const sigAlgName = oids[sigAlgOid] || sigAlgOid

  const rawSigStr = (sigBitString.bitStringContents ?? sigBitString.value) as string
  const sigDer = binaryStringToUint8(rawSigStr.charCodeAt(0) === 0 ? rawSigStr.slice(1) : rawSigStr)

  let verifyKey: CryptoKey
  let verifyAlg: AlgorithmIdentifier | EcdsaParams
  let ecCoordLen: number | undefined

  if (issuerKeyOrCert && typeof issuerKeyOrCert !== 'string') {
    verifyKey = issuerKeyOrCert
    if (sigAlgName === 'ecdsa-with-SHA384') {
      verifyAlg = { name: 'ECDSA', hash: 'SHA-384' }
      ecCoordLen = 48
    }
    else if (sigAlgName === 'ecdsa-with-SHA256') {
      verifyAlg = { name: 'ECDSA', hash: 'SHA-256' }
      ecCoordLen = 32
    }
    else if (sigAlgName === 'ecdsa-with-SHA512') {
      verifyAlg = { name: 'ECDSA', hash: 'SHA-512' }
      ecCoordLen = 66
    }
    else if (sigAlgName.startsWith('ml-dsa-')) {
      verifyAlg = { name: sigAlgName.toUpperCase() }
    }
    else if (sigAlgName === 'EdDSA25519') {
      verifyAlg = { name: 'Ed25519' }
    }
    else {
      throw new Error(`Unsupported X.509 signature algorithm: ${sigAlgName}`)
    }
  }
  else {
    let spkiDer: Uint8Array
    if (!issuerKeyOrCert) {
      spkiDer = extractSpkiDerFromCert(certDer)
    }
    else {
      const msg = decodePem(issuerKeyOrCert)[0]
      const msgBytes = binaryStringToUint8(msg.body as unknown as string)
      spkiDer = msg.type === 'CERTIFICATE' ? extractSpkiDerFromCert(msgBytes) : msgBytes
    }
    const imported = await importVerifyKeyFromSpki(spkiDer, sigAlgName)
    verifyKey = imported.key
    verifyAlg = imported.verifyAlg
    ecCoordLen = imported.ecCoordLen
  }

  const verifySig = ecCoordLen ? derToP1363Signature(sigDer, ecCoordLen) : sigDer
  return await crypto.subtle.verify(verifyAlg, verifyKey, verifySig as BufferSource, tbsDer as BufferSource)
}
