/**
 * Authenticated AES-GCM Encryption/Decryption and HKDF using Web Crypto API
 * (Bun/Node/Browser compatible).
 *
 * Post-quantum note:
 * AES-256-GCM provides ~128-bit post-quantum security against Grover's algorithm
 * and aligns with NSA CNSA 2.0 symmetric requirements. Prefer 256-bit keys
 * (the default) over 128-bit keys for long-lived confidentiality.
 */

export interface EncryptOptions {
  /**
   * Only authenticated AES-GCM is supported. Unauthenticated modes such as
   * raw AES-CBC are intentionally not offered because they are vulnerable to
   * tampering and padding-oracle attacks.
   */
  algorithm?: 'AES-GCM'
  /**
   * Symmetric key size in bits. Defaults to 256 (recommended for post-quantum
   * Grover resistance and NSA CNSA 2.0 alignment).
   */
  keyLength?: 128 | 192 | 256
  /**
   * Optional 12-byte GCM nonce. Must be unique per key. If omitted a fresh
   * CSPRNG nonce is generated, which is the recommended usage.
   */
  iv?: Uint8Array
  /**
   * PBKDF2-HMAC-SHA256 iteration count. Defaults to 600,000 (OWASP 2023+ guidance).
   * Must be at least 100,000.
   */
  iterations?: number
  /**
   * Optional Additional Authenticated Data (AAD) bound to the GCM tag without
   * being encrypted (e.g. record headers, tenant IDs, protocol version).
   */
  additionalData?: string | Uint8Array
}

export interface DecryptOptions {
  /** Must match the keyLength used during encrypt() (default: 256). */
  keyLength?: 128 | 192 | 256
  /** Must match the PBKDF2 iterations used during encrypt() (default: 600,000). */
  iterations?: number
  /** Must match the AAD passed to encrypt(), if any. */
  additionalData?: string | Uint8Array
}

export interface RawEncryptOptions {
  /** Optional 12-byte GCM nonce. Omit to generate a fresh CSPRNG nonce. */
  iv?: Uint8Array
  /** Optional Additional Authenticated Data (AAD). */
  additionalData?: string | Uint8Array
}

export interface RawDecryptOptions {
  /** Must match the AAD passed to encryptWithKey(), if any. */
  additionalData?: string | Uint8Array
}

export interface HkdfOptions {
  /** Hash algorithm for HKDF (default: 'SHA-384' for CNSA 2.0 alignment). */
  hash?: 'SHA-256' | 'SHA-384' | 'SHA-512'
  /** Optional salt (recommended; defaults to zero-length if omitted). */
  salt?: Uint8Array
  /** Domain separation / context info string or bytes. */
  info?: string | Uint8Array
  /** Output key material length in bytes (default: 32 for AES-256). */
  length?: number
}

export interface EncryptResult {
  encrypted: string
  iv: string
  algorithm: string
}

export interface EncryptedEnvelope {
  v: 2
  alg: 'AES-256-GCM'
  kdf: 'PBKDF2-SHA256'
  iter: number
  kid?: string
  salt: string
  iv: string
  ct: string
}

export interface EnvelopeEncryptOptions {
  /** PBKDF2-HMAC-SHA256 iterations (default: 600,000; bounds: 100,000..5,000,000). */
  iterations?: number
  /** Optional key ID (`kid`) bound to the GCM authentication tag. */
  kid?: string
  /** Optional Additional Authenticated Data (AAD). */
  additionalData?: string | Uint8Array
}

export interface EnvelopeDecryptOptions {
  /** Must match the AAD passed to `encryptEnvelope()`, if any. */
  additionalData?: string | Uint8Array
}

/** AES-GCM standard nonce length in bytes (96 bits). */
const GCM_IV_LENGTH = 12
/** PBKDF2 salt length in bytes (128 bits). */
const SALT_LENGTH = 16
/** AES-GCM authentication tag length in bytes (128 bits). */
const GCM_TAG_LENGTH = 16
/** OWASP 2023+ recommended PBKDF2-HMAC-SHA256 iteration count. */
export const DEFAULT_PBKDF2_ITERATIONS = 600_000
/** Minimum allowed PBKDF2 iteration count (also matches legacy ciphertexts). */
export const MIN_PBKDF2_ITERATIONS = 100_000
/** Maximum allowed PBKDF2 iteration count to prevent CPU DoS on untrusted envelopes. */
export const MAX_PBKDF2_ITERATIONS = 5_000_000

function toUint8Array(data: string | Uint8Array): Uint8Array {
  return typeof data === 'string' ? new TextEncoder().encode(data) : data
}

/**
 * Generate a cryptographic key from a passphrase using PBKDF2-HMAC-SHA256.
 */
async function deriveKey(
  passphrase: string,
  salt: Uint8Array,
  keyLength: 128 | 192 | 256 = 256,
  iterations: number = DEFAULT_PBKDF2_ITERATIONS,
): Promise<CryptoKey> {
  if (!Number.isInteger(iterations) || iterations < MIN_PBKDF2_ITERATIONS) {
    throw new Error(`PBKDF2 iterations must be an integer >= ${MIN_PBKDF2_ITERATIONS}`)
  }

  const encoder = new TextEncoder()
  const passphraseKey = await crypto.subtle.importKey(
    'raw',
    encoder.encode(passphrase),
    { name: 'PBKDF2' },
    false,
    ['deriveKey'],
  )

  return await crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: salt as BufferSource,
      iterations,
      hash: 'SHA-256',
    },
    passphraseKey,
    { name: 'AES-GCM', length: keyLength },
    false,
    ['encrypt', 'decrypt'],
  )
}

/**
 * Derive domain-separated key material using HKDF (RFC 5869).
 * Defaults to HKDF-SHA-384 with 32-byte output (suitable for AES-256-GCM keys).
 */
export async function hkdf(
  ikm: Uint8Array,
  options?: HkdfOptions,
): Promise<Uint8Array> {
  const hash = options?.hash ?? 'SHA-384'
  const length = options?.length ?? 32
  if (!Number.isInteger(length) || length <= 0) {
    throw new Error('HKDF output length must be a positive integer')
  }

  const salt = options?.salt ?? new Uint8Array(0)
  const info = options?.info ? toUint8Array(options.info) : new Uint8Array(0)

  const baseKey = await crypto.subtle.importKey(
    'raw',
    ikm as BufferSource,
    { name: 'HKDF' },
    false,
    ['deriveBits'],
  )

  const bits = await crypto.subtle.deriveBits(
    {
      name: 'HKDF',
      hash,
      salt: salt as BufferSource,
      info: info as BufferSource,
    },
    baseKey,
    length * 8,
  )

  return new Uint8Array(bits)
}

/**
 * Encrypt a message using passphrase-derived AES-GCM (default AES-256-GCM).
 */
export async function encrypt(
  message: string,
  passphrase: string,
  options?: EncryptOptions,
): Promise<EncryptResult> {
  const algorithm = 'AES-GCM'
  const keyLength = options?.keyLength ?? 256
  const iterations = options?.iterations ?? DEFAULT_PBKDF2_ITERATIONS
  const iv = options?.iv || crypto.getRandomValues(new Uint8Array(GCM_IV_LENGTH))

  // GCM nonces must be exactly 12 bytes so that decrypt() can locate the
  // ciphertext boundary in the serialized salt||iv||ciphertext blob.
  if (iv.length !== GCM_IV_LENGTH)
    throw new Error(`AES-GCM IV must be exactly ${GCM_IV_LENGTH} bytes`)

  // Generate salt for key derivation
  const salt = crypto.getRandomValues(new Uint8Array(SALT_LENGTH))

  // Derive key from passphrase
  const key = await deriveKey(passphrase, salt, keyLength, iterations)

  // Encrypt the message
  const encoder = new TextEncoder()
  const gcmParams: AesGcmParams = {
    name: algorithm,
    iv: iv as BufferSource,
    ...(options?.additionalData !== undefined
      ? { additionalData: toUint8Array(options.additionalData) as BufferSource }
      : {}),
  }

  const encrypted = await crypto.subtle.encrypt(
    gcmParams,
    key,
    encoder.encode(message),
  )

  // Combine salt + IV + encrypted data
  const combined = new Uint8Array(salt.length + iv.length + encrypted.byteLength)
  combined.set(salt, 0)
  combined.set(iv, salt.length)
  combined.set(new Uint8Array(encrypted), salt.length + iv.length)

  // Convert to base64
  return {
    encrypted: Buffer.from(combined).toString('base64'),
    iv: Buffer.from(iv).toString('base64'),
    algorithm,
  }
}

/**
 * Decrypt a passphrase-encrypted AES-GCM message.
 */
export async function decrypt(
  encryptedData: string,
  passphrase: string,
  options?: DecryptOptions,
): Promise<string> {
  const keyLength = options?.keyLength ?? 256
  const iterations = options?.iterations ?? DEFAULT_PBKDF2_ITERATIONS

  // Decode from base64
  const combined = Buffer.from(encryptedData, 'base64')

  // The blob must contain salt + IV + at least the 16-byte GCM auth tag.
  const minLength = SALT_LENGTH + GCM_IV_LENGTH + GCM_TAG_LENGTH
  if (combined.length < minLength)
    throw new Error('Invalid ciphertext: too short')

  // Extract salt, IV, and encrypted data
  const salt = combined.slice(0, SALT_LENGTH)
  const iv = combined.slice(SALT_LENGTH, SALT_LENGTH + GCM_IV_LENGTH)
  const encrypted = combined.slice(SALT_LENGTH + GCM_IV_LENGTH)

  // Derive key from passphrase
  const key = await deriveKey(passphrase, salt, keyLength, iterations)

  // Always decrypt with authenticated AES-GCM. The algorithm is fixed (never
  // caller-supplied) so a malicious ciphertext cannot downgrade the mode, and
  // GCM verifies the auth tag, rejecting any tampered ciphertext.
  const gcmParams: AesGcmParams = {
    name: 'AES-GCM',
    iv: iv as BufferSource,
    ...(options?.additionalData !== undefined
      ? { additionalData: toUint8Array(options.additionalData) as BufferSource }
      : {}),
  }

  const decrypted = await crypto.subtle.decrypt(
    gcmParams,
    key,
    encrypted,
  )

  // Convert back to string
  const decoder = new TextDecoder()
  return decoder.decode(decrypted)
}

async function importRawAesGcmKey(key: Uint8Array | CryptoKey, usage: 'encrypt' | 'decrypt'): Promise<CryptoKey> {
  if (!(key instanceof Uint8Array)) {
    return key
  }
  if (key.length !== 16 && key.length !== 24 && key.length !== 32) {
    throw new Error('AES-GCM key must be 16, 24, or 32 bytes (32 bytes / AES-256 recommended)')
  }
  return await crypto.subtle.importKey(
    'raw',
    key as BufferSource,
    { name: 'AES-GCM' },
    false,
    [usage],
  )
}

/**
 * Encrypt data directly with a high-entropy symmetric key (e.g. 32-byte AES-256 key
 * from HKDF or a post-quantum KEM) using AES-GCM. Returns base64(iv || ciphertext || tag).
 */
export async function encryptWithKey(
  message: string | Uint8Array,
  key: Uint8Array | CryptoKey,
  options?: RawEncryptOptions,
): Promise<EncryptResult> {
  const iv = options?.iv || crypto.getRandomValues(new Uint8Array(GCM_IV_LENGTH))
  if (iv.length !== GCM_IV_LENGTH) {
    throw new Error(`AES-GCM IV must be exactly ${GCM_IV_LENGTH} bytes`)
  }

  const cryptoKey = await importRawAesGcmKey(key, 'encrypt')
  const gcmParams: AesGcmParams = {
    name: 'AES-GCM',
    iv: iv as BufferSource,
    ...(options?.additionalData !== undefined
      ? { additionalData: toUint8Array(options.additionalData) as BufferSource }
      : {}),
  }

  const encrypted = await crypto.subtle.encrypt(
    gcmParams,
    cryptoKey,
    toUint8Array(message) as BufferSource,
  )

  const combined = new Uint8Array(iv.length + encrypted.byteLength)
  combined.set(iv, 0)
  combined.set(new Uint8Array(encrypted), iv.length)

  return {
    encrypted: Buffer.from(combined).toString('base64'),
    iv: Buffer.from(iv).toString('base64'),
    algorithm: 'AES-GCM',
  }
}

/**
 * Decrypt a blob produced by encryptWithKey() using a raw symmetric key or CryptoKey.
 */
export async function decryptWithKey(
  encryptedData: string,
  key: Uint8Array | CryptoKey,
  options?: RawDecryptOptions,
): Promise<Uint8Array> {
  const combined = Buffer.from(encryptedData, 'base64')
  const minLength = GCM_IV_LENGTH + GCM_TAG_LENGTH
  if (combined.length < minLength) {
    throw new Error('Invalid ciphertext: too short')
  }

  const iv = combined.slice(0, GCM_IV_LENGTH)
  const ciphertext = combined.slice(GCM_IV_LENGTH)

  const cryptoKey = await importRawAesGcmKey(key, 'decrypt')
  const gcmParams: AesGcmParams = {
    name: 'AES-GCM',
    iv: iv as BufferSource,
    ...(options?.additionalData !== undefined
      ? { additionalData: toUint8Array(options.additionalData) as BufferSource }
      : {}),
  }

  const decrypted = await crypto.subtle.decrypt(gcmParams, cryptoKey, ciphertext)
  return new Uint8Array(decrypted)
}

/**
 * Encrypt into a crypto-agile, self-describing v2 envelope (`AES-256-GCM` +
 * `PBKDF2-SHA256`) that authenticates its own KDF/algorithm/kid metadata via AAD
 * so future iteration or algorithm upgrades remain seamlessly decryptable.
 */
export async function encryptEnvelope(
  message: string,
  passphrase: string,
  options?: EnvelopeEncryptOptions,
): Promise<EncryptedEnvelope> {
  const iter = options?.iterations ?? DEFAULT_PBKDF2_ITERATIONS
  if (!Number.isInteger(iter) || iter < MIN_PBKDF2_ITERATIONS || iter > MAX_PBKDF2_ITERATIONS) {
    throw new RangeError(`PBKDF2 iterations must be an integer between ${MIN_PBKDF2_ITERATIONS} and ${MAX_PBKDF2_ITERATIONS}`)
  }

  const salt = crypto.getRandomValues(new Uint8Array(SALT_LENGTH))
  const iv = crypto.getRandomValues(new Uint8Array(GCM_IV_LENGTH))
  const key = await deriveKey(passphrase, salt, 256, iter)

  const headerAad = new TextEncoder().encode(`v2|AES-256-GCM|PBKDF2-SHA256|${iter}|${options?.kid ?? ''}|`)
  const extraAad = options?.additionalData !== undefined ? toUint8Array(options.additionalData) : new Uint8Array(0)
  const aad = new Uint8Array(headerAad.length + extraAad.length)
  aad.set(headerAad, 0)
  aad.set(extraAad, headerAad.length)

  const encrypted = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: iv as BufferSource, additionalData: aad as BufferSource },
    key,
    new TextEncoder().encode(message),
  )

  return {
    v: 2,
    alg: 'AES-256-GCM',
    kdf: 'PBKDF2-SHA256',
    iter,
    ...(options?.kid ? { kid: options.kid } : {}),
    salt: Buffer.from(salt).toString('base64'),
    iv: Buffer.from(iv).toString('base64'),
    ct: Buffer.from(encrypted).toString('base64'),
  }
}

/**
 * Decrypt a self-describing v2 envelope produced by `encryptEnvelope()`.
 * Rejects tampered header parameters (iterations/alg/kid) and DoS iteration counts.
 */
export async function decryptEnvelope(
  envelope: EncryptedEnvelope,
  passphrase: string,
  options?: EnvelopeDecryptOptions,
): Promise<string> {
  if (envelope.v !== 2 || envelope.alg !== 'AES-256-GCM' || envelope.kdf !== 'PBKDF2-SHA256') {
    throw new Error('Unsupported or invalid encrypted envelope metadata')
  }
  if (!Number.isInteger(envelope.iter) || envelope.iter < MIN_PBKDF2_ITERATIONS || envelope.iter > MAX_PBKDF2_ITERATIONS) {
    throw new RangeError(`Envelope PBKDF2 iterations must be between ${MIN_PBKDF2_ITERATIONS} and ${MAX_PBKDF2_ITERATIONS}`)
  }

  const salt = new Uint8Array(Buffer.from(envelope.salt, 'base64'))
  const iv = new Uint8Array(Buffer.from(envelope.iv, 'base64'))
  const ct = new Uint8Array(Buffer.from(envelope.ct, 'base64'))
  if (salt.length !== SALT_LENGTH || iv.length !== GCM_IV_LENGTH || ct.length < GCM_TAG_LENGTH) {
    throw new Error('Malformed encrypted envelope')
  }

  const key = await deriveKey(passphrase, salt, 256, envelope.iter)
  const headerAad = new TextEncoder().encode(`v2|AES-256-GCM|PBKDF2-SHA256|${envelope.iter}|${envelope.kid ?? ''}|`)
  const extraAad = options?.additionalData !== undefined ? toUint8Array(options.additionalData) : new Uint8Array(0)
  const aad = new Uint8Array(headerAad.length + extraAad.length)
  aad.set(headerAad, 0)
  aad.set(extraAad, headerAad.length)

  const decrypted = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: iv as BufferSource, additionalData: aad as BufferSource },
    key,
    ct as BufferSource,
  )
  return new TextDecoder().decode(decrypted)
}

/**
 * Simple base64 encode (Bun native)
 */
export function base64Encode(input: string): string {
  return Buffer.from(input, 'utf-8').toString('base64')
}

/**
 * Simple base64 decode (Bun native)
 */
export function base64Decode(input: string): string {
  return Buffer.from(input, 'base64').toString('utf-8')
}
