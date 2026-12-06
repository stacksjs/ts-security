/**
 * Information-Theoretically Secure Shamir's Secret Sharing over GF(2^8).
 *
 * Unconditionally quantum-safe: fewer than `threshold` shares reveal zero bits
 * of information about the secret even to an adversary with unbounded quantum
 * computing power.
 *
 * Uses constant-time algebraic GF(2^8) arithmetic (Rijndael polynomial 0x11B,
 * no secret-indexed lookup tables) and optional SHA-384 integrity verification
 * so corrupted or wrong-threshold reconstructions are immediately detected.
 */

import { constantTimeEqual, randomBytes } from './key'
import { wipeBytes } from './vault'

export interface SplitSecretOptions {
  /** Total number of shares to generate (2–255). */
  shares: number
  /** Minimum number of shares required to reconstruct the secret (2–shares). */
  threshold: number
  /**
   * Append a 16-byte SHA-384 integrity tag before splitting so `combineShares()`
   * rejects corrupted shares or wrong-threshold combinations (default: true).
   */
  authenticated?: boolean
}

const INTEGRITY_TAG_BYTES = 16

/**
 * Constant-time multiplication in GF(2^8) modulo x^8 + x^4 + x^3 + x + 1 (0x11B).
 */
function gfMul(a: number, b: number): number {
  let p = 0
  let aa = a & 0xFF
  let bb = b & 0xFF
  for (let i = 0; i < 8; i++) {
    const mask = -(bb & 1)
    p ^= aa & mask
    const hi = aa & 0x80
    aa = (aa << 1) & 0xFF
    aa ^= 0x1B & (-(hi >>> 7))
    bb >>>= 1
  }
  return p & 0xFF
}

/**
 * Constant-time multiplicative inverse in GF(2^8) using Fermat's Little Theorem:
 * a^(-1) = a^254 in GF(2^8) (returns 0 for 0).
 */
function gfInv(a: number): number {
  const a2 = gfMul(a, a)
  const a4 = gfMul(a2, a2)
  const a8 = gfMul(a4, a4)
  const a16 = gfMul(a8, a8)
  const a32 = gfMul(a16, a16)
  const a64 = gfMul(a32, a32)
  const a128 = gfMul(a64, a64)
  return gfMul(gfMul(gfMul(gfMul(gfMul(gfMul(a2, a4), a8), a16), a32), a64), a128)
}

function gfDiv(a: number, b: number): number {
  if ((b & 0xFF) === 0) {
    throw new Error('Division by zero in GF(2^8)')
  }
  return gfMul(a, gfInv(b))
}

function evalPolynomial(coeffs: Uint8Array, x: number): number {
  // Horner's method: coeffs[0] is secret byte, coeffs[1..t-1] are random coefficients
  let result = 0
  for (let i = coeffs.length - 1; i >= 0; i--) {
    result = gfMul(result, x) ^ coeffs[i]
  }
  return result & 0xFF
}

function toBase64Url(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

function fromBase64Url(input: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]+$/.test(input)) {
    throw new Error('Invalid base64url characters in share')
  }
  const padded = input.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (input.length % 4)) % 4)
  return new Uint8Array(Buffer.from(padded, 'base64'))
}

function computeIntegrityTag(data: Uint8Array): Uint8Array {
  const hasher = new Bun.CryptoHasher('sha384')
  hasher.update('ts-security:sss1:')
  hasher.update(data)
  return new Uint8Array(hasher.digest()).subarray(0, INTEGRITY_TAG_BYTES)
}

/**
 * Split a secret (`Uint8Array` or UTF-8 string) into `shares` threshold shares
 * where any `threshold` shares reconstruct the exact secret and fewer than
 * `threshold` shares reveal zero information.
 */
export function splitSecret(
  secret: Uint8Array | string,
  options: SplitSecretOptions,
): string[] {
  const { shares, threshold, authenticated = true } = options
  if (!Number.isInteger(shares) || shares < 2 || shares > 255) {
    throw new RangeError('shares must be an integer between 2 and 255')
  }
  if (!Number.isInteger(threshold) || threshold < 2 || threshold > shares) {
    throw new RangeError(`threshold must be an integer between 2 and ${shares}`)
  }

  const secretBytes = typeof secret === 'string' ? new TextEncoder().encode(secret) : secret
  if (secretBytes.length === 0) {
    throw new Error('Secret must not be empty')
  }

  let payload: Uint8Array
  if (authenticated) {
    const tag = computeIntegrityTag(secretBytes)
    payload = new Uint8Array(secretBytes.length + INTEGRITY_TAG_BYTES)
    payload.set(secretBytes, 0)
    payload.set(tag, secretBytes.length)
  }
  else {
    payload = secretBytes.slice()
  }

  const shareBuffers = Array.from({ length: shares }, () => new Uint8Array(payload.length))
  const coeffs = new Uint8Array(threshold)

  try {
    for (let byteIdx = 0; byteIdx < payload.length; byteIdx++) {
      coeffs[0] = payload[byteIdx]
      const rand = randomBytes(threshold - 1)
      coeffs.set(rand, 1)
      wipeBytes(rand)

      for (let s = 0; s < shares; s++) {
        const x = s + 1 // Share x-coordinates are 1..shares (never 0)
        shareBuffers[s][byteIdx] = evalPolynomial(coeffs, x)
      }
    }

    const prefix = authenticated ? 'sss1a' : 'sss1'
    return shareBuffers.map((buf, idx) => `${prefix}:${threshold}:${idx + 1}:${toBase64Url(buf)}`)
  }
  finally {
    wipeBytes(coeffs, payload)
    for (const b of shareBuffers) {
      wipeBytes(b)
    }
  }
}

/**
 * Reconstruct a secret from `threshold` or more shares produced by `splitSecret()`.
 * Verifies share structure, duplicate share IDs, minimum threshold, and (for
 * authenticated shares) the embedded SHA-384 integrity tag.
 */
export function combineShares(shares: string[]): Uint8Array {
  if (shares.length < 2) {
    throw new Error('At least 2 shares are required to reconstruct a secret')
  }

  const parsed: Array<{ authenticated: boolean, threshold: number, x: number, y: Uint8Array }> = []
  const seenX = new Set<number>()

  for (const raw of shares) {
    const parts = raw.trim().split(':')
    if (parts.length !== 4 || (parts[0] !== 'sss1a' && parts[0] !== 'sss1')) {
      throw new Error('Invalid Shamir share format')
    }
    const authenticated = parts[0] === 'sss1a'
    const threshold = Number.parseInt(parts[1], 10)
    const x = Number.parseInt(parts[2], 10)
    if (!Number.isInteger(threshold) || threshold < 2 || threshold > 255) {
      throw new Error('Invalid share threshold metadata')
    }
    if (!Number.isInteger(x) || x < 1 || x > 255) {
      throw new Error('Invalid share identifier')
    }
    if (seenX.has(x)) {
      throw new Error(`Duplicate share identifier: ${x}`)
    }
    seenX.add(x)
    parsed.push({
      authenticated,
      threshold,
      x,
      y: fromBase64Url(parts[3]),
    })
  }

  const expectedAuth = parsed[0].authenticated
  const expectedThreshold = parsed[0].threshold
  const byteLen = parsed[0].y.length
  if (byteLen === 0) {
    throw new Error('Empty share payload')
  }
  for (const s of parsed) {
    if (s.authenticated !== expectedAuth || s.threshold !== expectedThreshold || s.y.length !== byteLen) {
      throw new Error('Incompatible Shamir shares (mismatched mode, threshold, or payload length)')
    }
  }
  if (parsed.length < expectedThreshold) {
    throw new Error(`Insufficient shares: received ${parsed.length}, require at least ${expectedThreshold}`)
  }

  // Use the first `expectedThreshold` shares for Lagrange interpolation at x = 0
  const subset = parsed.slice(0, expectedThreshold)
  const lagrangeAtZero = new Uint8Array(subset.length)
  for (let i = 0; i < subset.length; i++) {
    let num = 1
    let den = 1
    for (let j = 0; j < subset.length; j++) {
      if (i === j) continue
      num = gfMul(num, subset[j].x)
      den = gfMul(den, subset[i].x ^ subset[j].x)
    }
    lagrangeAtZero[i] = gfDiv(num, den)
  }

  const recovered = new Uint8Array(byteLen)
  for (let byteIdx = 0; byteIdx < byteLen; byteIdx++) {
    let acc = 0
    for (let i = 0; i < subset.length; i++) {
      acc ^= gfMul(subset[i].y[byteIdx], lagrangeAtZero[i])
    }
    recovered[byteIdx] = acc & 0xFF
  }

  if (!expectedAuth) {
    return recovered
  }

  if (recovered.length <= INTEGRITY_TAG_BYTES) {
    wipeBytes(recovered)
    throw new Error('Corrupted authenticated share payload')
  }

  const secret = recovered.subarray(0, recovered.length - INTEGRITY_TAG_BYTES).slice()
  const embeddedTag = recovered.subarray(recovered.length - INTEGRITY_TAG_BYTES)
  const expectedTag = computeIntegrityTag(secret)
  const valid = constantTimeEqual(embeddedTag, expectedTag)
  wipeBytes(recovered, expectedTag)

  if (!valid) {
    wipeBytes(secret)
    throw new Error('Share integrity verification failed (corrupted or mismatched shares)')
  }

  return secret
}
