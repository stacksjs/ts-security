/**
 * Hashing and HMAC utilities using Bun native crypto.
 *
 * Post-quantum note:
 * Prefer SHA-384, SHA-512, SHA3-384, SHA3-512, or BLAKE2b-512 for long-term
 * collision resistance (>= 192-bit classical / quantum-safe under CNSA 2.0).
 */

import { constantTimeEqual } from './key'

export type HashAlgorithm =
  | 'md5'
  | 'sha1'
  | 'sha256'
  | 'sha384'
  | 'sha512'
  | 'sha3-256'
  | 'sha3-384'
  | 'sha3-512'
  | 'blake2b256'
  | 'blake2b512'

export interface HashOptions {
  algorithm?: HashAlgorithm
  encoding?: 'hex' | 'base64'
}

/**
 * Generate a hash using Bun's native crypto (defaults to SHA-256).
 */
export function hash(input: string | Buffer | Uint8Array, options?: HashOptions): string {
  const algorithm = options?.algorithm || 'sha256'
  const encoding = options?.encoding || 'hex'

  const hasher = new Bun.CryptoHasher(algorithm)
  hasher.update(input)

  return hasher.digest(encoding)
}

/**
 * Generate MD5 hash.
 *
 * @deprecated MD5 is cryptographically broken (trivial collisions). Use only for
 * legacy non-security checksums; prefer `sha384`, `sha512`, or `sha3_384`.
 */
export function md5(input: string | Buffer | Uint8Array, encoding: 'hex' | 'base64' = 'hex'): string {
  return hash(input, { algorithm: 'md5', encoding })
}

/**
 * Generate SHA-1 hash.
 *
 * @deprecated SHA-1 is broken against collision attacks (SHAttered). Do not use
 * for signatures, certificates, or integrity checks; prefer `sha384` or `sha512`.
 */
export function sha1(input: string | Buffer | Uint8Array, encoding: 'hex' | 'base64' = 'hex'): string {
  return hash(input, { algorithm: 'sha1', encoding })
}

/**
 * Generate SHA-256 hash.
 */
export function sha256(input: string | Buffer | Uint8Array, encoding: 'hex' | 'base64' = 'hex'): string {
  return hash(input, { algorithm: 'sha256', encoding })
}

/**
 * Generate SHA-384 hash (required by NSA CNSA 2.0 alongside P-384 and AES-256).
 */
export function sha384(input: string | Buffer | Uint8Array, encoding: 'hex' | 'base64' = 'hex'): string {
  return hash(input, { algorithm: 'sha384', encoding })
}

/**
 * Generate SHA-512 hash (CNSA 2.0 approved).
 */
export function sha512(input: string | Buffer | Uint8Array, encoding: 'hex' | 'base64' = 'hex'): string {
  return hash(input, { algorithm: 'sha512', encoding })
}

/**
 * Generate SHA3-256 hash (FIPS 202 sponge construction).
 */
export function sha3_256(input: string | Buffer | Uint8Array, encoding: 'hex' | 'base64' = 'hex'): string {
  return hash(input, { algorithm: 'sha3-256', encoding })
}

/**
 * Generate SHA3-384 hash (FIPS 202 sponge construction).
 */
export function sha3_384(input: string | Buffer | Uint8Array, encoding: 'hex' | 'base64' = 'hex'): string {
  return hash(input, { algorithm: 'sha3-384', encoding })
}

/**
 * Generate SHA3-512 hash (FIPS 202 sponge construction).
 */
export function sha3_512(input: string | Buffer | Uint8Array, encoding: 'hex' | 'base64' = 'hex'): string {
  return hash(input, { algorithm: 'sha3-512', encoding })
}

/**
 * Generate BLAKE2b-256 hash.
 */
export function blake2b256(input: string | Buffer | Uint8Array, encoding: 'hex' | 'base64' = 'hex'): string {
  return hash(input, { algorithm: 'blake2b256', encoding })
}

/**
 * Generate BLAKE2b-512 hash.
 */
export function blake2b512(input: string | Buffer | Uint8Array, encoding: 'hex' | 'base64' = 'hex'): string {
  return hash(input, { algorithm: 'blake2b512', encoding })
}

/**
 * Generate an HMAC using SHA-256, SHA-384, or SHA-512.
 */
export function hmac(
  input: string | Buffer | Uint8Array,
  key: string | Buffer | Uint8Array,
  algorithm: 'sha256' | 'sha384' | 'sha512' = 'sha256',
  encoding: 'hex' | 'base64' = 'hex',
): string {
  const hasher = new Bun.CryptoHasher(algorithm, key)
  hasher.update(input)
  return hasher.digest(encoding)
}

/**
 * Verify an HMAC in constant time to avoid timing side-channel leaks.
 */
export function verifyHmac(
  input: string | Buffer | Uint8Array,
  key: string | Buffer | Uint8Array,
  expectedMac: string,
  algorithm: 'sha256' | 'sha384' | 'sha512' = 'sha256',
  encoding: 'hex' | 'base64' = 'hex',
): boolean {
  const computed = hmac(input, key, algorithm, encoding)
  return constantTimeEqual(computed, expectedMac)
}
