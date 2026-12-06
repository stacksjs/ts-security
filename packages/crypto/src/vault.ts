/**
 * Key Management & Vault Utilities:
 * - RFC 3394 AES-256-KW key wrapping (`wrapKey` / `unwrapKey`) for DEK/KEK hierarchies
 * - Authenticated AES-256-GCM key wrapping with AAD (`wrapKeyGcm` / `unwrapKeyGcm`)
 * - Secret buffer zeroization (`wipeBytes`)
 * - Native Ed25519 & X25519 WebCrypto helpers
 * - CSPRNG passphrase generator & password entropy/strength estimator
 */

import type { EncryptedEnvelope } from './encrypt'
import { decryptEnvelope, decryptWithKey, encryptEnvelope, encryptWithKey } from './encrypt'
import { randomInt } from './key'

export interface PasswordStrengthReport {
  score: 0 | 1 | 2 | 3 | 4
  label: 'very-weak' | 'weak' | 'fair' | 'strong' | 'very-strong'
  entropyBits: number
  length: number
  suggestions: string[]
}

// ---------------------------------------------------------------------------
// Secret Memory Zeroization
// ---------------------------------------------------------------------------

/**
 * Overwrite one or more sensitive byte buffers with zeros in-place.
 * Call in `finally` blocks after using raw symmetric keys or plaintext secrets.
 */
export function wipeBytes(...buffers: (Uint8Array | null | undefined)[]): void {
  for (const buf of buffers) {
    if (buf instanceof Uint8Array) {
      buf.fill(0)
    }
  }
}

// ---------------------------------------------------------------------------
// RFC 3394 AES-256-KW Key Wrapping (DEK / KEK Envelope Key Management)
// ---------------------------------------------------------------------------

async function importAesKwKey(kek: Uint8Array | CryptoKey, usage: 'wrapKey' | 'unwrapKey'): Promise<CryptoKey> {
  if (!(kek instanceof Uint8Array)) {
    return kek
  }
  if (kek.length !== 16 && kek.length !== 24 && kek.length !== 32) {
    throw new Error('AES-KW wrapping key (KEK) must be 16, 24, or 32 bytes (32 bytes / AES-256 recommended)')
  }
  return await crypto.subtle.importKey(
    'raw',
    kek as BufferSource,
    { name: 'AES-KW' },
    false,
    [usage],
  )
}

/**
 * Wrap a raw symmetric Data Encryption Key (DEK) using RFC 3394 AES-KW
 * (defaults to AES-256-KW when given a 32-byte KEK).
 * The DEK length must be a multiple of 8 bytes and >= 16 bytes (e.g. 32 bytes for AES-256).
 */
export async function wrapKey(
  dek: Uint8Array,
  kek: Uint8Array | CryptoKey,
): Promise<Uint8Array> {
  if (dek.length < 16 || dek.length % 8 !== 0) {
    throw new Error('AES-KW target key (DEK) must be >= 16 bytes and a multiple of 8 bytes')
  }

  const wrappingKey = await importAesKwKey(kek, 'wrapKey')
  const dekKey = await crypto.subtle.importKey(
    'raw',
    dek as BufferSource,
    { name: 'AES-GCM' },
    true,
    ['encrypt', 'decrypt'],
  )
  const wrapped = await crypto.subtle.wrapKey('raw', dekKey, wrappingKey, 'AES-KW')
  return new Uint8Array(wrapped)
}

/**
 * Unwrap a raw symmetric Data Encryption Key (DEK) wrapped by `wrapKey()`.
 * Verifies the RFC 3394 integrity check value and throws on tampering or wrong KEK.
 */
export async function unwrapKey(
  wrappedDek: Uint8Array,
  kek: Uint8Array | CryptoKey,
): Promise<Uint8Array> {
  if (wrappedDek.length < 24 || wrappedDek.length % 8 !== 0) {
    throw new Error('Invalid AES-KW wrapped key length')
  }

  const unwrappingKey = await importAesKwKey(kek, 'unwrapKey')
  const dekKey = await crypto.subtle.unwrapKey(
    'raw',
    wrappedDek as BufferSource,
    unwrappingKey,
    'AES-KW',
    { name: 'AES-GCM' },
    true,
    ['encrypt', 'decrypt'],
  )
  const raw = await crypto.subtle.exportKey('raw', dekKey)
  return new Uint8Array(raw)
}

/**
 * Wrap a raw key using authenticated AES-256-GCM with optional AAD context
 * (binds tenant/purpose metadata to the wrapped key).
 */
export async function wrapKeyGcm(
  dek: Uint8Array,
  kek: Uint8Array | CryptoKey,
  options?: { additionalData?: string | Uint8Array },
): Promise<string> {
  const { encrypted } = await encryptWithKey(dek, kek, options)
  return encrypted
}

/**
 * Unwrap a raw key wrapped by `wrapKeyGcm()`.
 */
export async function unwrapKeyGcm(
  wrappedDek: string,
  kek: Uint8Array | CryptoKey,
  options?: { additionalData?: string | Uint8Array },
): Promise<Uint8Array> {
  return await decryptWithKey(wrappedDek, kek, options)
}

// ---------------------------------------------------------------------------
// Native WebCrypto Ed25519 & X25519 Helpers
// ---------------------------------------------------------------------------

function toBytes(input: string | Uint8Array): Uint8Array {
  return typeof input === 'string' ? new TextEncoder().encode(input) : input
}

/**
 * Generate an Ed25519 digital signature key pair using native WebCrypto.
 */
export async function generateEd25519KeyPair(): Promise<CryptoKeyPair> {
  return await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']) as CryptoKeyPair
}

/**
 * Sign a message with an Ed25519 private key.
 */
export async function ed25519Sign(
  message: string | Uint8Array,
  privateKey: CryptoKey,
): Promise<Uint8Array> {
  const sig = await crypto.subtle.sign({ name: 'Ed25519' }, privateKey, toBytes(message) as BufferSource)
  return new Uint8Array(sig)
}

/**
 * Verify an Ed25519 signature.
 */
export async function ed25519Verify(
  message: string | Uint8Array,
  signature: Uint8Array,
  publicKey: CryptoKey,
): Promise<boolean> {
  return await crypto.subtle.verify(
    { name: 'Ed25519' },
    publicKey,
    signature as BufferSource,
    toBytes(message) as BufferSource,
  )
}

/**
 * Generate an X25519 key agreement key pair using native WebCrypto.
 * For post-quantum key agreement, prefer `generateHybridKemKeyPair('ML-KEM-768')`.
 */
export async function generateX25519KeyPair(): Promise<CryptoKeyPair> {
  return await crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']) as CryptoKeyPair
}

/**
 * Perform X25519 Diffie-Hellman key agreement returning a 32-byte shared secret.
 */
export async function x25519DeriveSharedSecret(
  privateKey: CryptoKey,
  peerPublicKey: CryptoKey,
): Promise<Uint8Array> {
  const bits = await crypto.subtle.deriveBits(
    { name: 'X25519', public: peerPublicKey },
    privateKey,
    256,
  )
  return new Uint8Array(bits)
}

// ---------------------------------------------------------------------------
// High-Entropy Passphrase Generation & Strength Estimation
// ---------------------------------------------------------------------------

const PASSPHRASE_CHARSET = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*-_'

/**
 * Generate a cryptographically random high-entropy secret string (default: 24 chars, ~148 bits).
 * Uses unbiased rejection sampling over a human-readable alphabet (excluding ambiguous `0/O/1/l/I`).
 */
export function generatePassphrase(
  length: number = 24,
  options?: { charset?: string, groupSize?: number, separator?: string },
): string {
  if (!Number.isInteger(length) || length < 8) {
    throw new RangeError('Passphrase length must be an integer >= 8')
  }
  const sep = options?.separator ?? '-'
  const rawCharset = options?.charset ?? PASSPHRASE_CHARSET
  // When grouping with default charset, exclude separator chars so groups stay unambiguous
  const charset = (!options?.charset && options?.groupSize && options.groupSize > 0)
    ? Array.from(rawCharset).filter(ch => !sep.includes(ch)).join('')
    : rawCharset
  if (charset.length < 16) {
    throw new RangeError('Charset must contain at least 16 distinct characters')
  }

  const chars: string[] = []
  for (let i = 0; i < length; i++) {
    chars.push(charset[randomInt(0, charset.length - 1)])
  }

  if (options?.groupSize && options.groupSize > 0) {
    const groups: string[] = []
    for (let i = 0; i < chars.length; i += options.groupSize) {
      groups.push(chars.slice(i, i + options.groupSize).join(''))
    }
    return groups.join(sep)
  }

  return chars.join('')
}

/**
 * Estimate password strength and Shannon-style character-pool entropy (in bits)
 * with actionable hardening suggestions.
 */
export function estimatePasswordStrength(password: string): PasswordStrengthReport {
  const length = password.length
  const suggestions: string[] = []

  const hasLower = /[a-z]/.test(password)
  const hasUpper = /[A-Z]/.test(password)
  const hasDigit = /\d/.test(password)
  const hasSymbol = /[^a-zA-Z0-9]/.test(password)

  let poolSize = 0
  if (hasLower) poolSize += 26
  if (hasUpper) poolSize += 26
  if (hasDigit) poolSize += 10
  if (hasSymbol) poolSize += 33

  // Penalize repeated characters (e.g. "aaaaaaaaaaaa")
  const uniqueChars = new Set(password).size
  const uniquenessRatio = length > 0 ? uniqueChars / length : 0
  const effectiveLength = length * Math.min(1, uniquenessRatio * 1.4)
  const entropyBits = poolSize > 0 ? Math.round(effectiveLength * Math.log2(poolSize) * 10) / 10 : 0

  if (length < 12) suggestions.push('Use at least 12–16 characters (longer passphrases beat complex short passwords).')
  if (!hasLower || !hasUpper) suggestions.push('Mix uppercase and lowercase letters.')
  if (!hasDigit) suggestions.push('Include numbers.')
  if (!hasSymbol) suggestions.push('Include symbols or use a multi-word random passphrase.')
  if (length >= 6 && uniquenessRatio < 0.5) suggestions.push('Avoid repeating the same characters.')

  let score: PasswordStrengthReport['score']
  let label: PasswordStrengthReport['label']
  if (entropyBits < 28 || length < 8) {
    score = 0
    label = 'very-weak'
  }
  else if (entropyBits < 45) {
    score = 1
    label = 'weak'
  }
  else if (entropyBits < 65) {
    score = 2
    label = 'fair'
  }
  else if (entropyBits < 90) {
    score = 3
    label = 'strong'
  }
  else {
    score = 4
    label = 'very-strong'
  }

  return {
    score,
    label,
    entropyBits,
    length,
    suggestions,
  }
}

// ---------------------------------------------------------------------------
// Passphrase-Encrypted Private Key PEM & JSON Secret Storage
// ---------------------------------------------------------------------------

const ENCRYPTED_PEM_LABEL = 'TS-SECURITY ENCRYPTED PRIVATE KEY'

/**
 * Encrypt any PKCS#8 private key PEM (ECDSA P-384, ML-DSA, ML-KEM, Ed25519, X25519)
 * using a v2 authenticated `AES-256-GCM` + `PBKDF2-SHA256` (600,000 iterations) envelope,
 * wrapped in an ASCII-armored PEM block.
 */
export async function encryptPrivateKeyPem(
  privateKeyPem: string,
  passphrase: string,
  options?: { iterations?: number, kid?: string },
): Promise<string> {
  if (!privateKeyPem.includes('-----BEGIN')) {
    throw new Error('Expected a valid PEM-encoded private key')
  }
  const envelope = await encryptEnvelope(privateKeyPem, passphrase, {
    iterations: options?.iterations,
    kid: options?.kid,
    additionalData: ENCRYPTED_PEM_LABEL,
  })
  const b64 = Buffer.from(JSON.stringify(envelope), 'utf8').toString('base64')
  const lines = b64.match(/.{1,64}/g) ?? []
  return `-----BEGIN ${ENCRYPTED_PEM_LABEL}-----\n${lines.join('\n')}\n-----END ${ENCRYPTED_PEM_LABEL}-----\n`
}

/**
 * Decrypt a passphrase-protected private key PEM produced by `encryptPrivateKeyPem()`.
 */
export async function decryptPrivateKeyPem(
  encryptedPem: string,
  passphrase: string,
): Promise<string> {
  const beginMarker = `-----BEGIN ${ENCRYPTED_PEM_LABEL}-----`
  const endMarker = `-----END ${ENCRYPTED_PEM_LABEL}-----`
  const startIdx = encryptedPem.indexOf(beginMarker)
  const endIdx = encryptedPem.indexOf(endMarker)
  if (startIdx === -1 || endIdx === -1 || endIdx <= startIdx) {
    throw new Error(`Invalid encrypted PEM: missing "${ENCRYPTED_PEM_LABEL}" markers`)
  }
  const bodyB64 = encryptedPem.slice(startIdx + beginMarker.length, endIdx).replace(/\s+/g, '')
  const envelope = JSON.parse(Buffer.from(bodyB64, 'base64').toString('utf8')) as EncryptedEnvelope
  return await decryptEnvelope(envelope, passphrase, {
    additionalData: ENCRYPTED_PEM_LABEL,
  })
}

/**
 * Encrypt any JSON-serializable secret object (e.g. a `SerializedHybridKemPrivateKey`
 * or `SerializedHybridSignPrivateKey` bundle) into a v2 authenticated envelope.
 */
export async function encryptJsonSecret(
  value: unknown,
  passphrase: string,
  options?: { iterations?: number, kid?: string, additionalData?: string | Uint8Array },
): Promise<EncryptedEnvelope> {
  return await encryptEnvelope(JSON.stringify(value), passphrase, {
    iterations: options?.iterations,
    kid: options?.kid,
    additionalData: options?.additionalData ?? 'ts-security:json-secret:v1',
  })
}

/**
 * Decrypt a JSON secret envelope produced by `encryptJsonSecret()`.
 */
export async function decryptJsonSecret<T = unknown>(
  encryptedEnvelope: EncryptedEnvelope,
  passphrase: string,
  options?: { additionalData?: string | Uint8Array },
): Promise<T> {
  const json = await decryptEnvelope(encryptedEnvelope, passphrase, {
    additionalData: options?.additionalData ?? 'ts-security:json-secret:v1',
  })
  return JSON.parse(json) as T
}
