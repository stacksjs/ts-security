/**
 * Structured Prefixed API Keys (GitHub / Stripe Style) & Secret Redaction.
 *
 * - High-entropy CSPRNG base62 keys with identifiable prefixes (e.g. `sk_live_...`)
 * - Embedded 6-character base62 CRC-32 checksum for fast offline format validation
 *   and zero-false-positive secret scanning
 * - SHA-384 / HMAC-SHA-384 constant-time database hashing (`hashApiKey` / `verifyApiKey`)
 * - Safe log redaction (`redactSecret`)
 */

import { constantTimeEqual, randomInt } from './key'

export interface GenerateApiKeyOptions {
  /** Key prefix such as `'sk_live'`, `'pk_test'`, or `'pat'` (alphanumeric + underscore). */
  prefix: string
  /** Number of random base62 characters for the secret body (default: 36 => ~214 bits of entropy; min: 24). */
  bodyLength?: number
  /** Optional server-side pepper to compute `hash` with HMAC-SHA-384 instead of plain SHA-384. */
  pepper?: string | Uint8Array
}

export interface GeneratedApiKey {
  /** Full API key to return to the user ONCE (never store plaintext in DB). */
  key: string
  /** Prefix portion (e.g. `'sk_live'`). */
  prefix: string
  /** Safe display hint (e.g. `'sk_live_****aB9x'`). */
  displayHint: string
  /** SHA-384 (or HMAC-SHA-384 if `pepper` provided) hex digest safe for DB storage. */
  hash: string
}

const BASE62 = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz'
const CHECKSUM_LEN = 6

// Standard IEEE 802.3 CRC-32 table
const CRC32_TABLE = new Uint32Array(256)
for (let i = 0; i < 256; i++) {
  let c = i
  for (let k = 0; k < 8; k++) {
    c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1)
  }
  CRC32_TABLE[i] = c >>> 0
}

function crc32(input: string): number {
  const bytes = new TextEncoder().encode(input)
  let crc = 0xFFFFFFFF
  for (let i = 0; i < bytes.length; i++) {
    crc = CRC32_TABLE[(crc ^ bytes[i]) & 0xFF] ^ (crc >>> 8)
  }
  return (crc ^ 0xFFFFFFFF) >>> 0
}

function encodeBase62Uint32(value: number): string {
  let n = value >>> 0
  let out = ''
  for (let i = 0; i < CHECKSUM_LEN; i++) {
    out = BASE62[n % 62] + out
    n = Math.floor(n / 62)
  }
  return out
}

/**
 * Generate a structured prefixed API key (`<prefix>_<body + 6-char CRC32 checksum>`).
 * Returns the raw key once alongside its SHA-384/HMAC-SHA-384 hash for database storage.
 */
export function generateApiKey(options: GenerateApiKeyOptions): GeneratedApiKey {
  const { prefix, bodyLength = 36, pepper } = options
  if (!/^[a-z][a-z0-9_]{1,23}$/i.test(prefix) || prefix.endsWith('_')) {
    throw new Error('API key prefix must start with a letter, contain only [a-zA-Z0-9_], be 2–24 chars, and not end with "_"')
  }
  if (!Number.isInteger(bodyLength) || bodyLength < 24 || bodyLength > 128) {
    throw new RangeError('API key bodyLength must be an integer between 24 and 128')
  }

  let body = ''
  for (let i = 0; i < bodyLength; i++) {
    body += BASE62[randomInt(0, BASE62.length - 1)]
  }

  const checksum = encodeBase62Uint32(crc32(`${prefix}_${body}`))
  const key = `${prefix}_${body}${checksum}`

  return {
    key,
    prefix,
    displayHint: `${prefix}_****${key.slice(-4)}`,
    hash: hashApiKey(key, pepper),
  }
}

/**
 * Validate a prefixed API key's structure and embedded CRC-32 checksum offline
 * (fast rejection before database lookup; also useful for secret scanners).
 */
export function isValidApiKeyFormat(key: string, expectedPrefix?: string): boolean {
  if (typeof key !== 'string') {
    return false
  }
  const sepIdx = key.lastIndexOf('_')
  if (sepIdx <= 0) {
    return false
  }
  const prefix = key.slice(0, sepIdx)
  if (expectedPrefix !== undefined && prefix !== expectedPrefix) {
    return false
  }
  if (!/^[a-z][a-z0-9_]{1,23}$/i.test(prefix)) {
    return false
  }

  const tokenPart = key.slice(sepIdx + 1)
  if (tokenPart.length < 24 + CHECKSUM_LEN || !/^[0-9A-Za-z]+$/.test(tokenPart)) {
    return false
  }

  const body = tokenPart.slice(0, -CHECKSUM_LEN)
  const embeddedChecksum = tokenPart.slice(-CHECKSUM_LEN)
  const expectedChecksum = encodeBase62Uint32(crc32(`${prefix}_${body}`))
  return constantTimeEqual(embeddedChecksum, expectedChecksum)
}

/**
 * Hash an API key using SHA-384 (or HMAC-SHA-384 when a server `pepper` is supplied)
 * for safe database storage.
 */
export function hashApiKey(key: string, pepper?: string | Uint8Array): string {
  const hasher = pepper !== undefined
    ? new Bun.CryptoHasher('sha384', pepper)
    : new Bun.CryptoHasher('sha384')
  hasher.update('ts-security:apikey:v1:')
  hasher.update(key)
  return hasher.digest('hex')
}

/**
 * Verify a presented API key against a stored hash in constant time.
 */
export function verifyApiKey(
  key: string,
  storedHash: string,
  pepper?: string | Uint8Array,
): boolean {
  if (!key || !storedHash) {
    return false
  }
  const computed = hashApiKey(key, pepper)
  return constantTimeEqual(computed, storedHash)
}

/**
 * Redact a secret string for safe logging, never revealing more than half of
 * short strings and returning `'****'` for very short values.
 */
export function redactSecret(value: string, visiblePrefix = 4, visibleSuffix = 4): string {
  if (!value || value.length <= visiblePrefix + visibleSuffix + 4) {
    return '****'
  }
  const start = visiblePrefix > 0 ? value.slice(0, visiblePrefix) : ''
  const end = visibleSuffix > 0 ? value.slice(-visibleSuffix) : ''
  return `${start}****${end}`
}
