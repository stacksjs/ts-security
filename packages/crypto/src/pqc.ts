/**
 * Post-Quantum Cryptography (PQC) and NSA CNSA 2.0 / Interim Transitional Primitives.
 *
 * Uses standard Web Crypto API (BoringSSL-backed in Bun) with zero external dependencies:
 * - FIPS 203: ML-KEM-768 (NIST Level 3) and ML-KEM-1024 (NIST Level 5 / CNSA 2.0)
 * - FIPS 204: ML-DSA-44, ML-DSA-65 (NIST Level 3), and ML-DSA-87 (NIST Level 5 / CNSA 2.0)
 * - Hybrid Key Encapsulation: X25519MLKEM768 / X25519MLKEM1024 (transcript-bound HKDF-SHA-384)
 * - Hybrid Authenticated Encryption: X25519MLKEM768 + HKDF-SHA-384 + AES-256-GCM (RSA replacement)
 * - NSA Interim TLS/Certificate Guidance: ECDSA P-384 + SHA-384
 * - Hybrid Dual Signatures: ECDSA P-384 + ML-DSA-65 / ML-DSA-87
 * - Quantum Readiness Auditor: assessQuantumReadiness()
 */

import { decryptWithKey, encryptWithKey, hkdf } from './encrypt'
import { unwrapKey, wipeBytes, wrapKey } from './vault'

export type MlKemVariant = 'ML-KEM-768' | 'ML-KEM-1024'
export type MlDsaVariant = 'ML-DSA-44' | 'ML-DSA-65' | 'ML-DSA-87'
export type PqcKeyAlgorithm = MlKemVariant | MlDsaVariant | 'X25519' | 'ECDSA-P384'

export interface KemEncapsulationResult {
  algorithm: MlKemVariant
  ciphertext: Uint8Array
  sharedSecret: Uint8Array
}

export interface HybridKemPublicKey {
  algorithm: 'X25519MLKEM768' | 'X25519MLKEM1024'
  mlKemVariant: MlKemVariant
  x25519: CryptoKey
  mlKem: CryptoKey
}

export interface HybridKemPrivateKey {
  algorithm: 'X25519MLKEM768' | 'X25519MLKEM1024'
  mlKemVariant: MlKemVariant
  x25519: CryptoKey
  x25519Public: CryptoKey
  mlKem: CryptoKey
}

export interface HybridKemKeyPair {
  algorithm: 'X25519MLKEM768' | 'X25519MLKEM1024'
  publicKey: HybridKemPublicKey
  privateKey: HybridKemPrivateKey
}

export interface HybridKemCiphertext {
  algorithm: 'X25519MLKEM768' | 'X25519MLKEM1024'
  ephemeralPublicKey: Uint8Array
  kemCiphertext: Uint8Array
}

export interface HybridKemEncapsulationResult {
  ciphertext: HybridKemCiphertext
  sharedSecret: Uint8Array
}

export interface HybridEncryptedEnvelope {
  version: 1
  algorithm: 'X25519MLKEM768-AES-256-GCM' | 'X25519MLKEM1024-AES-256-GCM'
  ephemeralPublicKey: string
  kemCiphertext: string
  ciphertext: string
}

export interface HybridRecipient {
  /** Unique identifier for this recipient (e.g. key ID, email, or service name). */
  id: string
  /** Recipient's hybrid post-quantum public key (`X25519MLKEM768` or `X25519MLKEM1024`). */
  publicKey: HybridKemPublicKey
}

export interface HybridRecipientEntry {
  id: string
  algorithm: 'X25519MLKEM768' | 'X25519MLKEM1024'
  ephemeralPublicKey: string
  kemCiphertext: string
  wrappedDek: string
}

export interface HybridMultiRecipientEnvelope {
  version: 1
  cipher: 'AES-256-GCM'
  keyWrap: 'AES-256-KW'
  recipients: HybridRecipientEntry[]
  ciphertext: string
}

export interface HybridSignPublicKey {
  algorithm: 'ECDSA-P384+ML-DSA-44' | 'ECDSA-P384+ML-DSA-65' | 'ECDSA-P384+ML-DSA-87'
  mlDsaVariant: MlDsaVariant
  p384: CryptoKey
  mlDsa: CryptoKey
}

export interface HybridSignPrivateKey {
  algorithm: 'ECDSA-P384+ML-DSA-44' | 'ECDSA-P384+ML-DSA-65' | 'ECDSA-P384+ML-DSA-87'
  mlDsaVariant: MlDsaVariant
  p384: CryptoKey
  mlDsa: CryptoKey
}

export interface HybridSignKeyPair {
  algorithm: 'ECDSA-P384+ML-DSA-44' | 'ECDSA-P384+ML-DSA-65' | 'ECDSA-P384+ML-DSA-87'
  publicKey: HybridSignPublicKey
  privateKey: HybridSignPrivateKey
}

export interface HybridSignature {
  algorithm: 'ECDSA-P384+ML-DSA-44' | 'ECDSA-P384+ML-DSA-65' | 'ECDSA-P384+ML-DSA-87'
  classical: Uint8Array
  postQuantum: Uint8Array
}

export interface SerializedHybridKemPublicKey {
  version: 1
  algorithm: 'X25519MLKEM768' | 'X25519MLKEM1024'
  mlKemVariant: MlKemVariant
  x25519Pem: string
  mlKemPem: string
}

export interface SerializedHybridKemPrivateKey {
  version: 1
  algorithm: 'X25519MLKEM768' | 'X25519MLKEM1024'
  mlKemVariant: MlKemVariant
  x25519PrivatePem: string
  x25519PublicPem: string
  mlKemPrivatePem: string
}

export interface SerializedHybridSignPublicKey {
  version: 1
  algorithm: 'ECDSA-P384+ML-DSA-44' | 'ECDSA-P384+ML-DSA-65' | 'ECDSA-P384+ML-DSA-87'
  mlDsaVariant: MlDsaVariant
  p384Pem: string
  mlDsaPem: string
}

export interface SerializedHybridSignPrivateKey {
  version: 1
  algorithm: 'ECDSA-P384+ML-DSA-44' | 'ECDSA-P384+ML-DSA-65' | 'ECDSA-P384+ML-DSA-87'
  mlDsaVariant: MlDsaVariant
  p384PrivatePem: string
  mlDsaPrivatePem: string
}

export interface QuantumReadinessInput {
  /** TLS 1.3 key exchange group (e.g. 'X25519MLKEM768', 'ML-KEM-1024', 'X25519', 'RSA'). */
  tlsKeyExchange?: 'X25519MLKEM768' | 'X25519MLKEM1024' | 'ML-KEM-768' | 'ML-KEM-1024' | 'X25519' | 'P-384' | 'P-256' | 'RSA'
  /** Server/code-signing certificate key type. */
  certificateKeyType?: 'ML-DSA-87' | 'ML-DSA-65' | 'MTC' | 'P-384' | 'P-256' | 'Ed25519' | 'RSA-4096' | 'RSA-3072' | 'RSA-2048' | 'RSA-1024'
  /** Symmetric cipher in use. */
  symmetricCipher?: 'AES-256-GCM' | 'ChaCha20-Poly1305' | 'AES-128-GCM' | 'AES-256-CBC' | 'AES-128-CBC' | '3DES'
  /** Hash algorithm in use. */
  hashAlgorithm?: 'SHA-512' | 'SHA-384' | 'SHA3-512' | 'SHA3-384' | 'SHA-256' | 'SHA-1' | 'MD5'
}

export interface QuantumReadinessFinding {
  category: 'key-exchange' | 'certificate' | 'symmetric' | 'hash'
  severity: 'ok' | 'info' | 'warn' | 'critical'
  message: string
  recommendation: string
}

export interface QuantumReadinessReport {
  score: number
  maxScore: 100
  status: 'post-quantum-native' | 'post-quantum-ready-interim' | 'transitional' | 'vulnerable-hndl'
  findings: QuantumReadinessFinding[]
}

/**
 * Recommended post-quantum and transitional algorithm defaults aligned with
 * NIST FIPS 203/204, NIST IR 8547, and NSA CNSA 2.0 / interim web guidance.
 */
export const PQC_RECOMMENDATIONS: Readonly<{
  tlsKeyExchange: 'X25519MLKEM768'
  cnsa2Kem: 'ML-KEM-1024'
  cnsa2Signature: 'ML-DSA-87'
  defaultSignature: 'ML-DSA-65'
  interimTlsCertificateCurve: 'P-384'
  symmetricCipher: 'AES-256-GCM'
  hash: 'SHA-384'
}> = {
  tlsKeyExchange: 'X25519MLKEM768',
  cnsa2Kem: 'ML-KEM-1024',
  cnsa2Signature: 'ML-DSA-87',
  defaultSignature: 'ML-DSA-65',
  interimTlsCertificateCurve: 'P-384',
  symmetricCipher: 'AES-256-GCM',
  hash: 'SHA-384',
}

type SubtlePqc = SubtleCrypto & {
  encapsulateBits: (
    algorithm: AlgorithmIdentifier,
    encapsulationKey: CryptoKey,
  ) => Promise<{ ciphertext: ArrayBuffer, sharedKey: ArrayBuffer }>
  decapsulateBits: (
    algorithm: AlgorithmIdentifier,
    decapsulationKey: CryptoKey,
    ciphertext: BufferSource,
  ) => Promise<ArrayBuffer>
}

function getSubtlePqc(): SubtlePqc {
  return crypto.subtle as SubtlePqc
}

function toBytes(input: string | Uint8Array): Uint8Array {
  return typeof input === 'string' ? new TextEncoder().encode(input) : input
}

function concatBytes(...chunks: Uint8Array[]): Uint8Array {
  let total = 0
  for (const c of chunks) total += c.length
  const out = new Uint8Array(total)
  let offset = 0
  for (const c of chunks) {
    out.set(c, offset)
    offset += c.length
  }
  return out
}

function hybridAlgorithmName(mlKemVariant: MlKemVariant): 'X25519MLKEM768' | 'X25519MLKEM1024' {
  return mlKemVariant === 'ML-KEM-1024' ? 'X25519MLKEM1024' : 'X25519MLKEM768'
}

// ---------------------------------------------------------------------------
// FIPS 203: ML-KEM (Module-Lattice-Based Key-Encapsulation Mechanism)
// ---------------------------------------------------------------------------

/**
 * Generate an ML-KEM key pair (FIPS 203).
 * Defaults to `ML-KEM-768` (NIST Security Level 3); pass `'ML-KEM-1024'` for
 * NIST Level 5 / NSA CNSA 2.0 compliance.
 */
export async function generateMlKemKeyPair(
  variant: MlKemVariant = 'ML-KEM-768',
): Promise<CryptoKeyPair> {
  return await (crypto.subtle.generateKey as any)(
    { name: variant },
    true,
    ['encapsulateBits', 'decapsulateBits'],
  ) as CryptoKeyPair
}

/**
 * Encapsulate a fresh 32-byte shared secret to a recipient's ML-KEM public key.
 */
export async function mlKemEncapsulate(
  publicKey: CryptoKey,
  variant?: MlKemVariant,
): Promise<KemEncapsulationResult> {
  const alg = (variant ?? publicKey.algorithm.name) as MlKemVariant
  const { ciphertext, sharedKey } = await getSubtlePqc().encapsulateBits({ name: alg }, publicKey)
  return {
    algorithm: alg,
    ciphertext: new Uint8Array(ciphertext),
    sharedSecret: new Uint8Array(sharedKey),
  }
}

/**
 * Decapsulate a 32-byte shared secret using the recipient's ML-KEM private key.
 */
export async function mlKemDecapsulate(
  privateKey: CryptoKey,
  ciphertext: Uint8Array,
  variant?: MlKemVariant,
): Promise<Uint8Array> {
  const alg = (variant ?? privateKey.algorithm.name) as MlKemVariant
  const sharedKey = await getSubtlePqc().decapsulateBits(
    { name: alg },
    privateKey,
    ciphertext as BufferSource,
  )
  return new Uint8Array(sharedKey)
}

// ---------------------------------------------------------------------------
// Hybrid Post-Quantum KEM: X25519MLKEM768 / X25519MLKEM1024
// ---------------------------------------------------------------------------

/**
 * Generate a hybrid X25519 + ML-KEM key pair (`X25519MLKEM768` by default).
 * Remains secure as long as EITHER classical X25519 OR post-quantum ML-KEM holds.
 */
export async function generateHybridKemKeyPair(
  mlKemVariant: MlKemVariant = 'ML-KEM-768',
): Promise<HybridKemKeyPair> {
  const [x25519Kp, mlKemKp] = await Promise.all([
    crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']) as Promise<CryptoKeyPair>,
    generateMlKemKeyPair(mlKemVariant),
  ])

  const algorithm = hybridAlgorithmName(mlKemVariant)

  return {
    algorithm,
    publicKey: {
      algorithm,
      mlKemVariant,
      x25519: x25519Kp.publicKey,
      mlKem: mlKemKp.publicKey,
    },
    privateKey: {
      algorithm,
      mlKemVariant,
      x25519: x25519Kp.privateKey,
      x25519Public: x25519Kp.publicKey,
      mlKem: mlKemKp.privateKey,
    },
  }
}

async function combineHybridSecrets(
  algorithm: 'X25519MLKEM768' | 'X25519MLKEM1024',
  mlKemShared: Uint8Array,
  x25519Shared: Uint8Array,
  ephemeralPubRaw: Uint8Array,
  recipientPubRaw: Uint8Array,
  mlKemCiphertext: Uint8Array,
): Promise<Uint8Array> {
  // Transcript-bound combiner: hash full transcript with SHA-384 (48 bytes)
  // so HKDF info stays compact (< 1024-byte WebCrypto limit) while binding
  // both shared secrets and all public encapsulation values.
  const ikm = concatBytes(mlKemShared, x25519Shared)
  const transcript = concatBytes(ephemeralPubRaw, recipientPubRaw, mlKemCiphertext)
  const transcriptHash = new Uint8Array(await crypto.subtle.digest('SHA-384', transcript as BufferSource))
  const label = new TextEncoder().encode(`ts-security:${algorithm}:v1:`)
  const info = concatBytes(label, transcriptHash)
  return await hkdf(ikm, { hash: 'SHA-384', info, length: 32 })
}

/**
 * Encapsulate a 32-byte hybrid post-quantum shared secret using X25519 + ML-KEM.
 */
export async function hybridKemEncapsulate(
  publicKey: HybridKemPublicKey,
): Promise<HybridKemEncapsulationResult> {
  const ephemeral = await crypto.subtle.generateKey(
    { name: 'X25519' },
    true,
    ['deriveBits'],
  ) as CryptoKeyPair

  const [x25519Bits, mlKemRes, ephemeralPubRawBuf, recipientPubRawBuf] = await Promise.all([
    crypto.subtle.deriveBits(
      { name: 'X25519', public: publicKey.x25519 },
      ephemeral.privateKey,
      256,
    ),
    mlKemEncapsulate(publicKey.mlKem, publicKey.mlKemVariant),
    crypto.subtle.exportKey('raw', ephemeral.publicKey),
    crypto.subtle.exportKey('raw', publicKey.x25519),
  ])

  const ephemeralPubRaw = new Uint8Array(ephemeralPubRawBuf)
  const recipientPubRaw = new Uint8Array(recipientPubRawBuf)
  const x25519Shared = new Uint8Array(x25519Bits)

  const sharedSecret = await combineHybridSecrets(
    publicKey.algorithm,
    mlKemRes.sharedSecret,
    x25519Shared,
    ephemeralPubRaw,
    recipientPubRaw,
    mlKemRes.ciphertext,
  )

  return {
    ciphertext: {
      algorithm: publicKey.algorithm,
      ephemeralPublicKey: ephemeralPubRaw,
      kemCiphertext: mlKemRes.ciphertext,
    },
    sharedSecret,
  }
}

/**
 * Decapsulate a 32-byte hybrid post-quantum shared secret using X25519 + ML-KEM.
 */
export async function hybridKemDecapsulate(
  privateKey: HybridKemPrivateKey,
  encapsulation: HybridKemCiphertext,
): Promise<Uint8Array> {
  if (encapsulation.algorithm !== privateKey.algorithm) {
    throw new Error(`Hybrid KEM algorithm mismatch: expected ${privateKey.algorithm}, got ${encapsulation.algorithm}`)
  }

  const ephemeralPubKey = await crypto.subtle.importKey(
    'raw',
    encapsulation.ephemeralPublicKey as BufferSource,
    { name: 'X25519' },
    true,
    [],
  )

  const [x25519Bits, mlKemShared, recipientPubRawBuf] = await Promise.all([
    crypto.subtle.deriveBits(
      { name: 'X25519', public: ephemeralPubKey },
      privateKey.x25519,
      256,
    ),
    mlKemDecapsulate(privateKey.mlKem, encapsulation.kemCiphertext, privateKey.mlKemVariant),
    crypto.subtle.exportKey('raw', privateKey.x25519Public),
  ])

  return await combineHybridSecrets(
    privateKey.algorithm,
    mlKemShared,
    new Uint8Array(x25519Bits),
    encapsulation.ephemeralPublicKey,
    new Uint8Array(recipientPubRawBuf),
    encapsulation.kemCiphertext,
  )
}

/**
 * Encrypt data to a recipient's hybrid post-quantum public key using
 * `X25519MLKEM768` (or `X25519MLKEM1024`) + `HKDF-SHA-384` + `AES-256-GCM`.
 *
 * Recommended quantum-safe replacement for RSA public-key encryption.
 */
export async function hybridEncrypt(
  plaintext: string | Uint8Array,
  recipientPublicKey: HybridKemPublicKey,
  options?: { additionalData?: string | Uint8Array },
): Promise<HybridEncryptedEnvelope> {
  const { ciphertext: kemCt, sharedSecret } = await hybridKemEncapsulate(recipientPublicKey)
  const algName: HybridEncryptedEnvelope['algorithm'] = `${recipientPublicKey.algorithm}-AES-256-GCM`

  const envelopeHeader = new TextEncoder().encode(`v1|${algName}|`)
  const aad = options?.additionalData !== undefined
    ? concatBytes(envelopeHeader, toBytes(options.additionalData))
    : envelopeHeader

  const { encrypted } = await encryptWithKey(plaintext, sharedSecret, { additionalData: aad })

  return {
    version: 1,
    algorithm: algName,
    ephemeralPublicKey: Buffer.from(kemCt.ephemeralPublicKey).toString('base64'),
    kemCiphertext: Buffer.from(kemCt.kemCiphertext).toString('base64'),
    ciphertext: encrypted,
  }
}

/**
 * Decrypt a hybrid post-quantum encrypted envelope using the recipient's private key.
 */
export async function hybridDecrypt(
  envelope: HybridEncryptedEnvelope,
  recipientPrivateKey: HybridKemPrivateKey,
  options?: { additionalData?: string | Uint8Array },
): Promise<Uint8Array> {
  if (envelope.version !== 1) {
    throw new Error(`Unsupported hybrid envelope version: ${String(envelope.version)}`)
  }
  const expectedAlg: HybridEncryptedEnvelope['algorithm'] = `${recipientPrivateKey.algorithm}-AES-256-GCM`
  if (envelope.algorithm !== expectedAlg) {
    throw new Error(`Envelope algorithm mismatch: expected ${expectedAlg}, got ${envelope.algorithm}`)
  }

  const sharedSecret = await hybridKemDecapsulate(recipientPrivateKey, {
    algorithm: recipientPrivateKey.algorithm,
    ephemeralPublicKey: new Uint8Array(Buffer.from(envelope.ephemeralPublicKey, 'base64')),
    kemCiphertext: new Uint8Array(Buffer.from(envelope.kemCiphertext, 'base64')),
  })

  const envelopeHeader = new TextEncoder().encode(`v1|${envelope.algorithm}|`)
  const aad = options?.additionalData !== undefined
    ? concatBytes(envelopeHeader, toBytes(options.additionalData))
    : envelopeHeader

  try {
    return await decryptWithKey(envelope.ciphertext, sharedSecret, { additionalData: aad })
  }
  finally {
    wipeBytes(sharedSecret)
  }
}

function buildMultiRecipientAad(
  recipients: Array<{ id: string, algorithm: string }>,
  additionalData?: string | Uint8Array,
): Uint8Array {
  const manifest = [...recipients]
    .sort((a, b) => a.id.localeCompare(b.id))
    .map(r => `${r.id}:${r.algorithm}`)
    .join(',')
  const header = new TextEncoder().encode(`v1|AES-256-GCM|AES-256-KW|${manifest}|`)
  return additionalData !== undefined ? concatBytes(header, toBytes(additionalData)) : header
}

/**
 * Encrypt a payload once with a fresh 256-bit Data Encryption Key (AES-256-GCM)
 * and encapsulate that DEK for multiple post-quantum hybrid recipients
 * (`X25519MLKEM768` or `X25519MLKEM1024`) using RFC 3394 `AES-256-KW`.
 *
 * Ideal for group messaging, backup escrow, or key-rotation overlap where
 * multiple recipients (or primary + recovery keys) need to decrypt the same
 * quantum-resistant envelope without duplicating the ciphertext.
 */
export async function hybridEncryptMulti(
  plaintext: string | Uint8Array,
  recipients: HybridRecipient[],
  options?: { additionalData?: string | Uint8Array },
): Promise<HybridMultiRecipientEnvelope> {
  if (recipients.length === 0) {
    throw new Error('At least one recipient is required')
  }

  const seenIds = new Set<string>()
  for (const r of recipients) {
    if (!r.id || r.id.includes(':') || r.id.includes(',') || r.id.includes('|')) {
      throw new Error(`Invalid recipient id: "${r.id}" (must be non-empty and not contain ":", ",", or "|")`)
    }
    if (seenIds.has(r.id)) {
      throw new Error(`Duplicate recipient id: "${r.id}"`)
    }
    seenIds.add(r.id)
  }

  const dek = crypto.getRandomValues(new Uint8Array(32))
  try {
    const recipientEntries: HybridRecipientEntry[] = []

    for (const recipient of recipients) {
      const { ciphertext: kemCt, sharedSecret } = await hybridKemEncapsulate(recipient.publicKey)
      try {
        const wrappedDek = await wrapKey(dek, sharedSecret)
        recipientEntries.push({
          id: recipient.id,
          algorithm: recipient.publicKey.algorithm,
          ephemeralPublicKey: Buffer.from(kemCt.ephemeralPublicKey).toString('base64'),
          kemCiphertext: Buffer.from(kemCt.kemCiphertext).toString('base64'),
          wrappedDek: Buffer.from(wrappedDek).toString('base64'),
        })
      }
      finally {
        wipeBytes(sharedSecret)
      }
    }

    const aad = buildMultiRecipientAad(recipientEntries, options?.additionalData)
    const { encrypted } = await encryptWithKey(plaintext, dek, { additionalData: aad })

    return {
      version: 1,
      cipher: 'AES-256-GCM',
      keyWrap: 'AES-256-KW',
      recipients: recipientEntries,
      ciphertext: encrypted,
    }
  }
  finally {
    wipeBytes(dek)
  }
}

/**
 * Decrypt a multi-recipient post-quantum hybrid envelope for a specific recipient.
 * Verifies the recipient's KEM encapsulation, AES-256-KW key unwrap integrity,
 * recipient-manifest AAD binding, and AES-256-GCM ciphertext authentication.
 */
export async function hybridDecryptMulti(
  envelope: HybridMultiRecipientEnvelope,
  recipientId: string,
  recipientPrivateKey: HybridKemPrivateKey,
  options?: { additionalData?: string | Uint8Array },
): Promise<Uint8Array> {
  if (envelope.version !== 1) {
    throw new Error(`Unsupported multi-recipient hybrid envelope version: ${String(envelope.version)}`)
  }
  if (envelope.cipher !== 'AES-256-GCM' || envelope.keyWrap !== 'AES-256-KW') {
    throw new Error(`Unsupported envelope cipher/keyWrap: ${envelope.cipher}/${envelope.keyWrap}`)
  }

  const entry = envelope.recipients.find(r => r.id === recipientId)
  if (!entry) {
    throw new Error(`Recipient "${recipientId}" not found in envelope`)
  }
  if (entry.algorithm !== recipientPrivateKey.algorithm) {
    throw new Error(`Recipient algorithm mismatch: expected ${recipientPrivateKey.algorithm}, got ${entry.algorithm}`)
  }

  const kek = await hybridKemDecapsulate(recipientPrivateKey, {
    algorithm: recipientPrivateKey.algorithm,
    ephemeralPublicKey: new Uint8Array(Buffer.from(entry.ephemeralPublicKey, 'base64')),
    kemCiphertext: new Uint8Array(Buffer.from(entry.kemCiphertext, 'base64')),
  })

  let dek: Uint8Array | undefined
  try {
    const wrappedDek = new Uint8Array(Buffer.from(entry.wrappedDek, 'base64'))
    dek = await unwrapKey(wrappedDek, kek)
  }
  finally {
    wipeBytes(kek)
  }

  try {
    const aad = buildMultiRecipientAad(envelope.recipients, options?.additionalData)
    return await decryptWithKey(envelope.ciphertext, dek, { additionalData: aad })
  }
  finally {
    wipeBytes(dek)
  }
}

// ---------------------------------------------------------------------------
// FIPS 204: ML-DSA (Module-Lattice-Based Digital Signature Algorithm)
// ---------------------------------------------------------------------------

/**
 * Generate an ML-DSA post-quantum digital signature key pair (FIPS 204).
 * Defaults to `ML-DSA-65` (NIST Level 3); pass `'ML-DSA-87'` for CNSA 2.0 / Level 5.
 */
export async function generateMlDsaKeyPair(
  variant: MlDsaVariant = 'ML-DSA-65',
): Promise<CryptoKeyPair> {
  return await (crypto.subtle.generateKey as any)(
    { name: variant },
    true,
    ['sign', 'verify'],
  ) as CryptoKeyPair
}

/**
 * Sign a message using an ML-DSA private key (FIPS 204).
 */
export async function mlDsaSign(
  message: string | Uint8Array,
  privateKey: CryptoKey,
  variant?: MlDsaVariant,
): Promise<Uint8Array> {
  const alg = (variant ?? privateKey.algorithm.name) as MlDsaVariant
  const sig = await crypto.subtle.sign(
    { name: alg },
    privateKey,
    toBytes(message) as BufferSource,
  )
  return new Uint8Array(sig)
}

/**
 * Verify an ML-DSA signature (FIPS 204).
 */
export async function mlDsaVerify(
  message: string | Uint8Array,
  signature: Uint8Array,
  publicKey: CryptoKey,
  variant?: MlDsaVariant,
): Promise<boolean> {
  const alg = (variant ?? publicKey.algorithm.name) as MlDsaVariant
  return await crypto.subtle.verify(
    { name: alg },
    publicKey,
    signature as BufferSource,
    toBytes(message) as BufferSource,
  )
}

// ---------------------------------------------------------------------------
// NSA Interim Guidance: ECDSA P-384 + SHA-384
// ---------------------------------------------------------------------------

/**
 * Generate an ECDSA P-384 (`secp384r1`) key pair aligned with NSA interim
 * certificate guidance (stronger 384-bit curve up from P-256 and RSA-2048).
 */
export async function generateP384KeyPair(): Promise<CryptoKeyPair> {
  return await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-384' },
    true,
    ['sign', 'verify'],
  )
}

/**
 * Sign a message using ECDSA P-384 with SHA-384.
 */
export async function p384Sign(
  message: string | Uint8Array,
  privateKey: CryptoKey,
): Promise<Uint8Array> {
  const sig = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-384' },
    privateKey,
    toBytes(message) as BufferSource,
  )
  return new Uint8Array(sig)
}

/**
 * Verify an ECDSA P-384 / SHA-384 signature.
 */
export async function p384Verify(
  message: string | Uint8Array,
  signature: Uint8Array,
  publicKey: CryptoKey,
): Promise<boolean> {
  return await crypto.subtle.verify(
    { name: 'ECDSA', hash: 'SHA-384' },
    publicKey,
    signature as BufferSource,
    toBytes(message) as BufferSource,
  )
}

// ---------------------------------------------------------------------------
// Hybrid Dual Signatures: ECDSA P-384 + ML-DSA
// ---------------------------------------------------------------------------

/**
 * Generate a hybrid dual-signature key pair combining classical ECDSA P-384
 * and post-quantum ML-DSA (default: `ML-DSA-65`).
 */
export async function generateHybridSignKeyPair(
  mlDsaVariant: MlDsaVariant = 'ML-DSA-65',
): Promise<HybridSignKeyPair> {
  const [p384Kp, mlDsaKp] = await Promise.all([
    generateP384KeyPair(),
    generateMlDsaKeyPair(mlDsaVariant),
  ])

  const algorithm: HybridSignKeyPair['algorithm'] = `ECDSA-P384+${mlDsaVariant}`

  return {
    algorithm,
    publicKey: {
      algorithm,
      mlDsaVariant,
      p384: p384Kp.publicKey,
      mlDsa: mlDsaKp.publicKey,
    },
    privateKey: {
      algorithm,
      mlDsaVariant,
      p384: p384Kp.privateKey,
      mlDsa: mlDsaKp.privateKey,
    },
  }
}

/**
 * Produce a hybrid dual signature (ECDSA P-384 + ML-DSA) with domain separation.
 */
export async function hybridSign(
  message: string | Uint8Array,
  privateKey: HybridSignPrivateKey,
): Promise<HybridSignature> {
  const domainMsg = concatBytes(
    new TextEncoder().encode(`ts-security:hybrid-sig:${privateKey.algorithm}:`),
    toBytes(message),
  )

  const [classical, postQuantum] = await Promise.all([
    p384Sign(domainMsg, privateKey.p384),
    mlDsaSign(domainMsg, privateKey.mlDsa, privateKey.mlDsaVariant),
  ])

  return {
    algorithm: privateKey.algorithm,
    classical,
    postQuantum,
  }
}

/**
 * Verify a hybrid dual signature. Returns true ONLY if BOTH the classical P-384
 * signature and the post-quantum ML-DSA signature are valid.
 */
export async function hybridVerify(
  message: string | Uint8Array,
  signature: HybridSignature,
  publicKey: HybridSignPublicKey,
): Promise<boolean> {
  if (signature.algorithm !== publicKey.algorithm) {
    return false
  }

  const domainMsg = concatBytes(
    new TextEncoder().encode(`ts-security:hybrid-sig:${publicKey.algorithm}:`),
    toBytes(message),
  )

  const [classicalOk, pqOk] = await Promise.all([
    p384Verify(domainMsg, signature.classical, publicKey.p384),
    mlDsaVerify(domainMsg, signature.postQuantum, publicKey.mlDsa, publicKey.mlDsaVariant),
  ])

  return classicalOk && pqOk
}

// ---------------------------------------------------------------------------
// SPKI / PKCS#8 PEM Serialization Helpers
// ---------------------------------------------------------------------------

function derToPem(der: ArrayBuffer, label: 'PUBLIC KEY' | 'PRIVATE KEY'): string {
  const b64 = Buffer.from(der).toString('base64')
  const lines = b64.match(/.{1,64}/g) ?? []
  return `-----BEGIN ${label}-----\n${lines.join('\n')}\n-----END ${label}-----\n`
}

function pemToDer(pem: string, expectedLabel: 'PUBLIC KEY' | 'PRIVATE KEY'): Uint8Array {
  const regex = new RegExp(
    `-----BEGIN ${expectedLabel}-----\\s*([A-Za-z0-9+/=\\s]+?)\\s*-----END ${expectedLabel}-----`,
  )
  const match = regex.exec(pem)
  if (!match) {
    throw new Error(`Invalid PEM: expected "${expectedLabel}" block`)
  }
  const cleanB64 = match[1].replace(/\s+/g, '')
  return new Uint8Array(Buffer.from(cleanB64, 'base64'))
}

function resolveImportAlgorithm(algorithm: PqcKeyAlgorithm): AlgorithmIdentifier | EcKeyImportParams {
  if (algorithm === 'ECDSA-P384') {
    return { name: 'ECDSA', namedCurve: 'P-384' }
  }
  return { name: algorithm }
}

/**
 * Export a WebCrypto public key (ML-KEM, ML-DSA, X25519, or ECDSA P-384) to SPKI PEM.
 */
export async function exportPublicKeyPem(key: CryptoKey): Promise<string> {
  const spki = await crypto.subtle.exportKey('spki', key)
  return derToPem(spki, 'PUBLIC KEY')
}

/**
 * Export a WebCrypto private key (ML-KEM, ML-DSA, X25519, or ECDSA P-384) to PKCS#8 PEM.
 */
export async function exportPrivateKeyPem(key: CryptoKey): Promise<string> {
  const pkcs8 = await crypto.subtle.exportKey('pkcs8', key)
  return derToPem(pkcs8, 'PRIVATE KEY')
}

/**
 * Import an SPKI PEM public key for ML-KEM, ML-DSA, X25519, or ECDSA P-384.
 */
export async function importPublicKeyPem(
  pem: string,
  algorithm: PqcKeyAlgorithm,
): Promise<CryptoKey> {
  const der = pemToDer(pem, 'PUBLIC KEY')
  const usages: string[] = algorithm.startsWith('ML-KEM')
    ? ['encapsulateBits']
    : algorithm === 'X25519'
      ? []
      : ['verify']
  return await (crypto.subtle.importKey as any)(
    'spki',
    der as BufferSource,
    resolveImportAlgorithm(algorithm),
    true,
    usages,
  ) as CryptoKey
}

/**
 * Import a PKCS#8 PEM private key for ML-KEM, ML-DSA, X25519, or ECDSA P-384.
 */
export async function importPrivateKeyPem(
  pem: string,
  algorithm: PqcKeyAlgorithm,
): Promise<CryptoKey> {
  const der = pemToDer(pem, 'PRIVATE KEY')
  const usages: string[] = algorithm.startsWith('ML-KEM')
    ? ['decapsulateBits']
    : algorithm === 'X25519'
      ? ['deriveBits']
      : ['sign']
  return await (crypto.subtle.importKey as any)(
    'pkcs8',
    der as BufferSource,
    resolveImportAlgorithm(algorithm),
    true,
    usages,
  ) as CryptoKey
}

/**
 * Serialize a `HybridKemPublicKey` (`X25519MLKEM768` / `X25519MLKEM1024`) to a
 * JSON-friendly PEM bundle for sharing or storage.
 */
export async function exportHybridKemPublicKey(
  key: HybridKemPublicKey,
): Promise<SerializedHybridKemPublicKey> {
  const [x25519Pem, mlKemPem] = await Promise.all([
    exportPublicKeyPem(key.x25519),
    exportPublicKeyPem(key.mlKem),
  ])
  return {
    version: 1,
    algorithm: key.algorithm,
    mlKemVariant: key.mlKemVariant,
    x25519Pem,
    mlKemPem,
  }
}

/**
 * Restore a `HybridKemPublicKey` from a serialized bundle.
 */
export async function importHybridKemPublicKey(
  bundle: SerializedHybridKemPublicKey,
): Promise<HybridKemPublicKey> {
  if (bundle.version !== 1) {
    throw new Error(`Unsupported hybrid KEM public key bundle version: ${String(bundle.version)}`)
  }
  const [x25519, mlKem] = await Promise.all([
    importPublicKeyPem(bundle.x25519Pem, 'X25519'),
    importPublicKeyPem(bundle.mlKemPem, bundle.mlKemVariant),
  ])
  return {
    algorithm: bundle.algorithm,
    mlKemVariant: bundle.mlKemVariant,
    x25519,
    mlKem,
  }
}

/**
 * Serialize a `HybridKemPrivateKey` to a JSON-friendly PEM bundle.
 * Always encrypt the output with `encryptJsonSecret()` before persisting to disk.
 */
export async function exportHybridKemPrivateKey(
  key: HybridKemPrivateKey,
): Promise<SerializedHybridKemPrivateKey> {
  const [x25519PrivatePem, x25519PublicPem, mlKemPrivatePem] = await Promise.all([
    exportPrivateKeyPem(key.x25519),
    exportPublicKeyPem(key.x25519Public),
    exportPrivateKeyPem(key.mlKem),
  ])
  return {
    version: 1,
    algorithm: key.algorithm,
    mlKemVariant: key.mlKemVariant,
    x25519PrivatePem,
    x25519PublicPem,
    mlKemPrivatePem,
  }
}

/**
 * Restore a `HybridKemPrivateKey` from a serialized bundle.
 */
export async function importHybridKemPrivateKey(
  bundle: SerializedHybridKemPrivateKey,
): Promise<HybridKemPrivateKey> {
  if (bundle.version !== 1) {
    throw new Error(`Unsupported hybrid KEM private key bundle version: ${String(bundle.version)}`)
  }
  const [x25519, x25519Public, mlKem] = await Promise.all([
    importPrivateKeyPem(bundle.x25519PrivatePem, 'X25519'),
    importPublicKeyPem(bundle.x25519PublicPem, 'X25519'),
    importPrivateKeyPem(bundle.mlKemPrivatePem, bundle.mlKemVariant),
  ])
  return {
    algorithm: bundle.algorithm,
    mlKemVariant: bundle.mlKemVariant,
    x25519,
    x25519Public,
    mlKem,
  }
}

/**
 * Serialize a `HybridSignPublicKey` (`ECDSA-P384 + ML-DSA`) to a JSON-friendly PEM bundle.
 */
export async function exportHybridSignPublicKey(
  key: HybridSignPublicKey,
): Promise<SerializedHybridSignPublicKey> {
  const [p384Pem, mlDsaPem] = await Promise.all([
    exportPublicKeyPem(key.p384),
    exportPublicKeyPem(key.mlDsa),
  ])
  return {
    version: 1,
    algorithm: key.algorithm,
    mlDsaVariant: key.mlDsaVariant,
    p384Pem,
    mlDsaPem,
  }
}

/**
 * Restore a `HybridSignPublicKey` from a serialized bundle.
 */
export async function importHybridSignPublicKey(
  bundle: SerializedHybridSignPublicKey,
): Promise<HybridSignPublicKey> {
  if (bundle.version !== 1) {
    throw new Error(`Unsupported hybrid Sign public key bundle version: ${String(bundle.version)}`)
  }
  const [p384, mlDsa] = await Promise.all([
    importPublicKeyPem(bundle.p384Pem, 'ECDSA-P384'),
    importPublicKeyPem(bundle.mlDsaPem, bundle.mlDsaVariant),
  ])
  return {
    algorithm: bundle.algorithm,
    mlDsaVariant: bundle.mlDsaVariant,
    p384,
    mlDsa,
  }
}

/**
 * Serialize a `HybridSignPrivateKey` to a JSON-friendly PEM bundle.
 * Always encrypt the output with `encryptJsonSecret()` before persisting to disk.
 */
export async function exportHybridSignPrivateKey(
  key: HybridSignPrivateKey,
): Promise<SerializedHybridSignPrivateKey> {
  const [p384PrivatePem, mlDsaPrivatePem] = await Promise.all([
    exportPrivateKeyPem(key.p384),
    exportPrivateKeyPem(key.mlDsa),
  ])
  return {
    version: 1,
    algorithm: key.algorithm,
    mlDsaVariant: key.mlDsaVariant,
    p384PrivatePem,
    mlDsaPrivatePem,
  }
}

/**
 * Restore a `HybridSignPrivateKey` from a serialized bundle.
 */
export async function importHybridSignPrivateKey(
  bundle: SerializedHybridSignPrivateKey,
): Promise<HybridSignPrivateKey> {
  if (bundle.version !== 1) {
    throw new Error(`Unsupported hybrid Sign private key bundle version: ${String(bundle.version)}`)
  }
  const [p384, mlDsa] = await Promise.all([
    importPrivateKeyPem(bundle.p384PrivatePem, 'ECDSA-P384'),
    importPrivateKeyPem(bundle.mlDsaPrivatePem, bundle.mlDsaVariant),
  ])
  return {
    algorithm: bundle.algorithm,
    mlDsaVariant: bundle.mlDsaVariant,
    p384,
    mlDsa,
  }
}

// ---------------------------------------------------------------------------
// Post-Quantum Readiness Auditor
// ---------------------------------------------------------------------------

/**
 * Evaluate a cryptographic configuration for post-quantum readiness against
 * NSA CNSA 2.0, NIST IR 8547, and modern open-web TLS benchmarks
 * (e.g. X25519MLKEM768 + P-384 + AES-256-GCM + SHA-384 scores 96/100 today,
 * with the remaining 4 points reserved for native post-quantum certificates
 * such as Merkle Tree Certificates / ML-DSA X.509).
 */
export function assessQuantumReadiness(input: QuantumReadinessInput): QuantumReadinessReport {
  const findings: QuantumReadinessFinding[] = []
  let score = 0

  // 1. Key Exchange / Traffic Encryption (50 points — highest HNDL priority!)
  const kex = input.tlsKeyExchange ?? 'RSA'
  if (kex === 'X25519MLKEM768' || kex === 'X25519MLKEM1024' || kex === 'ML-KEM-768' || kex === 'ML-KEM-1024') {
    score += 50
    findings.push({
      category: 'key-exchange',
      severity: 'ok',
      message: `Key exchange (${kex}) provides post-quantum protection against Harvest-Now, Decrypt-Later (HNDL) attacks.`,
      recommendation: 'Maintain hybrid X25519MLKEM768 (or ML-KEM-1024 for CNSA 2.0 environments).',
    })
  }
  else if (kex === 'X25519' || kex === 'P-384' || kex === 'P-256') {
    score += 10
    findings.push({
      category: 'key-exchange',
      severity: 'critical',
      message: `Classical ECDHE (${kex}) is vulnerable to Shor's algorithm and Harvest-Now, Decrypt-Later traffic capture.`,
      recommendation: 'Enable hybrid post-quantum TLS 1.3 key exchange (X25519MLKEM768) immediately.',
    })
  }
  else {
    findings.push({
      category: 'key-exchange',
      severity: 'critical',
      message: 'RSA key exchange lacks forward secrecy and is broken by Shor\'s algorithm.',
      recommendation: 'Disable RSA key exchange; require TLS 1.3 with X25519MLKEM768.',
    })
  }

  // 2. Certificate / Identity Signatures (25 points; P-384 = 21/25, native PQ = 25/25)
  const cert = input.certificateKeyType ?? 'RSA-2048'
  if (cert === 'ML-DSA-87' || cert === 'ML-DSA-65' || cert === 'MTC') {
    score += 25
    findings.push({
      category: 'certificate',
      severity: 'ok',
      message: `Native post-quantum certificate/signature (${cert}) resists quantum forgery.`,
      recommendation: 'Keep certificate chains aligned with FIPS 204 / IETF Merkle Tree Certificates.',
    })
  }
  else if (cert === 'P-384') {
    score += 21
    findings.push({
      category: 'certificate',
      severity: 'info',
      message: 'ECDSA P-384 aligns with NSA Cyber interim guidance (strongest widely supported web certificate today).',
      recommendation: 'Plan transition to native post-quantum certificates (Merkle Tree Certificates / ML-DSA) as CAs and browsers roll out support.',
    })
  }
  else if (cert === 'P-256' || cert === 'Ed25519') {
    score += 14
    findings.push({
      category: 'certificate',
      severity: 'warn',
      message: `${cert} is classical-only (~128-bit) and below NSA interim P-384 certificate guidance.`,
      recommendation: 'Upgrade TLS certificates to ECDSA P-384 (SHA-384) now, and adopt ML-DSA-65/87 for internal PKI and artifact signing.',
    })
  }
  else if (cert === 'RSA-4096' || cert === 'RSA-3072') {
    score += 8
    findings.push({
      category: 'certificate',
      severity: 'warn',
      message: `${cert} is vulnerable to Shor's algorithm and deprecated for new post-quantum-ready systems.`,
      recommendation: 'Migrate TLS certificates to ECDSA P-384 and internal/code signing to ML-DSA-65/87.',
    })
  }
  else {
    findings.push({
      category: 'certificate',
      severity: 'critical',
      message: `${cert} provides <= 112-bit classical security (deprecated by NIST IR 8547) and is vulnerable to Shor's algorithm.`,
      recommendation: 'Immediately migrate off RSA-2048/1024 to ECDSA P-384 for web TLS and ML-DSA-65/87 for application signatures.',
    })
  }

  // 3. Symmetric Encryption (15 points — Grover's algorithm halves effective key strength)
  const sym = input.symmetricCipher ?? 'AES-256-GCM'
  if (sym === 'AES-256-GCM' || sym === 'ChaCha20-Poly1305') {
    score += 15
    findings.push({
      category: 'symmetric',
      severity: 'ok',
      message: `${sym} provides 256-bit authenticated encryption (~128-bit post-quantum security against Grover's algorithm).`,
      recommendation: 'Continue using 256-bit AEAD with unique nonces.',
    })
  }
  else if (sym === 'AES-128-GCM') {
    score += 8
    findings.push({
      category: 'symmetric',
      severity: 'warn',
      message: 'AES-128-GCM drops toward ~64-bit effective security under Grover\'s algorithm (below CNSA 2.0).',
      recommendation: 'Upgrade to AES-256-GCM for long-term post-quantum confidentiality.',
    })
  }
  else {
    findings.push({
      category: 'symmetric',
      severity: 'critical',
      message: `${sym} is unauthenticated or legacy and does not meet modern or post-quantum security standards.`,
      recommendation: 'Replace immediately with authenticated AES-256-GCM.',
    })
  }

  // 4. Hash Function (10 points)
  const hash = input.hashAlgorithm ?? 'SHA-384'
  if (hash === 'SHA-384' || hash === 'SHA-512' || hash === 'SHA3-384' || hash === 'SHA3-512') {
    score += 10
    findings.push({
      category: 'hash',
      severity: 'ok',
      message: `${hash} meets NSA CNSA 2.0 post-quantum hash strength requirements.`,
      recommendation: 'Continue using >= 384-bit SHA-2 or SHA-3 hashes.',
    })
  }
  else if (hash === 'SHA-256') {
    score += 7
    findings.push({
      category: 'hash',
      severity: 'info',
      message: 'SHA-256 remains secure classically, though CNSA 2.0 standardizes on SHA-384/SHA-512.',
      recommendation: 'Prefer SHA-384 or SHA-512 for new certificates, KDFs, and long-lived signatures.',
    })
  }
  else {
    findings.push({
      category: 'hash',
      severity: 'critical',
      message: `${hash} is cryptographically broken against collisions.`,
      recommendation: 'Replace immediately with SHA-384, SHA-512, or SHA3-384.',
    })
  }

  let status: QuantumReadinessReport['status']
  if (score >= 100) {
    status = 'post-quantum-native'
  }
  else if (score >= 90) {
    status = 'post-quantum-ready-interim'
  }
  else if (score >= 60) {
    status = 'transitional'
  }
  else {
    status = 'vulnerable-hndl'
  }

  return {
    score,
    maxScore: 100,
    status,
    findings,
  }
}
