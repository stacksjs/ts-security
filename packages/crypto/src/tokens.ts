/**
 * Algorithm-pinned Post-Quantum & Modern Signed Tokens (JWS-style compact format).
 *
 * Quantum-safe replacement for legacy RS256/RS512 JWTs:
 * - FIPS 204: `ML-DSA-44`, `ML-DSA-65` (default), `ML-DSA-87` (CNSA 2.0)
 * - Hybrid dual signatures: `ECDSA-P384+ML-DSA-65`, `ECDSA-P384+ML-DSA-87`
 * - NSA interim classical: `ES384` (ECDSA P-384 + SHA-384)
 * - Modern classical: `EdDSA` (Ed25519)
 *
 * Security invariants:
 * - Strict algorithm pinning: `verifyToken` requires explicit allowed `algorithms`
 *   and rejects `alg: "none"`, symmetric HMAC confusion, or mismatched algorithms.
 * - Full standard claim validation (`exp`, `nbf`, `iss`, `aud`, `sub`).
 */

import type { HybridSignPrivateKey, HybridSignPublicKey, MlDsaVariant } from './pqc'
import { hybridSign, hybridVerify, mlDsaSign, mlDsaVerify, p384Sign, p384Verify } from './pqc'

export type TokenAlgorithm =
  | 'ML-DSA-44'
  | 'ML-DSA-65'
  | 'ML-DSA-87'
  | 'ECDSA-P384+ML-DSA-65'
  | 'ECDSA-P384+ML-DSA-87'
  | 'ES384'
  | 'EdDSA'

export interface TokenHeader {
  alg: TokenAlgorithm
  typ: 'JWT' | string
  kid?: string
}

export interface TokenClaims {
  iss?: string
  sub?: string
  aud?: string | string[]
  exp?: number
  nbf?: number
  iat?: number
  jti?: string
  [key: string]: unknown
}

export interface SignTokenOptions {
  /** Signature algorithm to use (required; e.g. 'ML-DSA-65', 'ML-DSA-87', 'ES384', 'ECDSA-P384+ML-DSA-65'). */
  algorithm: TokenAlgorithm
  /** Optional key ID (`kid`) header for key rotation. */
  kid?: string
  /** Optional `typ` header (default: 'JWT'). */
  typ?: string
  /** Token lifetime in seconds from now (sets `exp`). */
  expiresIn?: number
  /** Not-before offset in seconds from now or unix timestamp (sets `nbf`). */
  notBefore?: number
  /** Issuer claim (`iss`). */
  issuer?: string
  /** Subject claim (`sub`). */
  subject?: string
  /** Audience claim (`aud`). */
  audience?: string | string[]
  /** Token ID (`jti`). */
  jwtId?: string
  /** Override current unix timestamp in seconds (primarily for deterministic tests). */
  nowSeconds?: number
}

export interface VerifyTokenOptions {
  /**
   * Allowed algorithms (REQUIRED — strict pinning prevents `alg: "none"`
   * and algorithm-substitution attacks).
   */
  algorithms: TokenAlgorithm[]
  /** Expected issuer (`iss`). */
  issuer?: string
  /** Expected audience (`aud`). */
  audience?: string
  /** Expected subject (`sub`). */
  subject?: string
  /** Clock skew tolerance in seconds for `exp`/`nbf` checks (default: 0). */
  clockToleranceSeconds?: number
  /** Override current unix timestamp in seconds (primarily for deterministic tests). */
  nowSeconds?: number
}

export interface VerifiedToken<T extends TokenClaims = TokenClaims> {
  header: TokenHeader
  payload: T
}

function b64urlEncode(input: Uint8Array | string): string {
  const bytes = typeof input === 'string' ? new TextEncoder().encode(input) : input
  return Buffer.from(bytes)
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '')
}

function b64urlDecode(input: string): Uint8Array {
  if (!input || !/^[A-Za-z0-9_-]+$/.test(input) || input.length % 4 === 1) {
    throw new Error('Invalid base64url segment in token')
  }
  const padded = input.replace(/-/g, '+').replace(/_/g, '/')
    + '='.repeat((4 - (input.length % 4)) % 4)
  return new Uint8Array(Buffer.from(padded, 'base64'))
}

function encodeHybridSigBytes(classical: Uint8Array, postQuantum: Uint8Array): Uint8Array {
  if (classical.length > 0xFFFF) {
    throw new Error('Classical signature length exceeds 65535 bytes')
  }
  const out = new Uint8Array(2 + classical.length + postQuantum.length)
  out[0] = (classical.length >>> 8) & 0xFF
  out[1] = classical.length & 0xFF
  out.set(classical, 2)
  out.set(postQuantum, 2 + classical.length)
  return out
}

function decodeHybridSigBytes(raw: Uint8Array): { classical: Uint8Array, postQuantum: Uint8Array } {
  if (raw.length < 3) {
    throw new Error('Malformed hybrid signature')
  }
  const classicalLen = (raw[0] << 8) | raw[1]
  if (2 + classicalLen >= raw.length) {
    throw new Error('Malformed hybrid signature length')
  }
  return {
    classical: raw.subarray(2, 2 + classicalLen),
    postQuantum: raw.subarray(2 + classicalLen),
  }
}

function isHybridPrivateKey(key: CryptoKey | HybridSignPrivateKey): key is HybridSignPrivateKey {
  return typeof key === 'object' && key !== null && 'p384' in key && 'mlDsa' in key
}

function isHybridPublicKey(key: CryptoKey | HybridSignPublicKey): key is HybridSignPublicKey {
  return typeof key === 'object' && key !== null && 'p384' in key && 'mlDsa' in key
}

/**
 * Sign a structured claims object into a compact URL-safe token using a
 * post-quantum (`ML-DSA`), hybrid (`ECDSA-P384+ML-DSA`), `ES384`, or `EdDSA` key.
 */
export async function signToken(
  payload: TokenClaims,
  privateKey: CryptoKey | HybridSignPrivateKey,
  options: SignTokenOptions,
): Promise<string> {
  const now = options.nowSeconds ?? Math.floor(Date.now() / 1000)

  const header: TokenHeader = {
    alg: options.algorithm,
    typ: options.typ ?? 'JWT',
    ...(options.kid ? { kid: options.kid } : {}),
  }

  const claims: TokenClaims = {
    ...payload,
    iat: payload.iat ?? now,
  }
  if (options.expiresIn !== undefined) {
    claims.exp = now + options.expiresIn
  }
  if (options.notBefore !== undefined) {
    claims.nbf = options.notBefore
  }
  if (options.issuer !== undefined) {
    claims.iss = options.issuer
  }
  if (options.subject !== undefined) {
    claims.sub = options.subject
  }
  if (options.audience !== undefined) {
    claims.aud = options.audience
  }
  if (options.jwtId !== undefined) {
    claims.jti = options.jwtId
  }

  const signingInput = `${b64urlEncode(JSON.stringify(header))}.${b64urlEncode(JSON.stringify(claims))}`
  const signingBytes = new TextEncoder().encode(signingInput)

  let sigBytes: Uint8Array
  if (options.algorithm === 'ECDSA-P384+ML-DSA-65' || options.algorithm === 'ECDSA-P384+ML-DSA-87') {
    if (!isHybridPrivateKey(privateKey)) {
      throw new TypeError(`Algorithm ${options.algorithm} requires a HybridSignPrivateKey`)
    }
    const hybrid = await hybridSign(signingBytes, privateKey)
    sigBytes = encodeHybridSigBytes(hybrid.classical, hybrid.postQuantum)
  }
  else if (options.algorithm === 'ML-DSA-44' || options.algorithm === 'ML-DSA-65' || options.algorithm === 'ML-DSA-87') {
    if (isHybridPrivateKey(privateKey)) {
      throw new TypeError(`Algorithm ${options.algorithm} requires a CryptoKey, not a hybrid key`)
    }
    sigBytes = await mlDsaSign(signingBytes, privateKey, options.algorithm as MlDsaVariant)
  }
  else if (options.algorithm === 'ES384') {
    if (isHybridPrivateKey(privateKey)) {
      throw new TypeError('Algorithm ES384 requires an ECDSA P-384 CryptoKey')
    }
    sigBytes = await p384Sign(signingBytes, privateKey)
  }
  else if (options.algorithm === 'EdDSA') {
    if (isHybridPrivateKey(privateKey)) {
      throw new TypeError('Algorithm EdDSA requires an Ed25519 CryptoKey')
    }
    const raw = await crypto.subtle.sign({ name: 'Ed25519' }, privateKey, signingBytes as BufferSource)
    sigBytes = new Uint8Array(raw)
  }
  else {
    throw new Error(`Unsupported token algorithm: ${String(options.algorithm)}`)
  }

  return `${signingInput}.${b64urlEncode(sigBytes)}`
}

/**
 * Decode a token header and payload WITHOUT verifying its signature.
 * Never trust returned claims for authorization — always call `verifyToken()`.
 */
export function decodeTokenUnsafe<T extends TokenClaims = TokenClaims>(token: string): VerifiedToken<T> {
  const parts = token.split('.')
  if (parts.length !== 3) {
    throw new Error('Malformed token: expected 3 dot-separated segments')
  }
  const header = JSON.parse(new TextDecoder().decode(b64urlDecode(parts[0]))) as TokenHeader
  const payload = JSON.parse(new TextDecoder().decode(b64urlDecode(parts[1]))) as T
  return { header, payload }
}

/**
 * Verify a compact token's cryptographic signature and claims with strict
 * algorithm pinning. Throws on invalid signature, algorithm mismatch, or
 * failed claim checks.
 */
export async function verifyToken<T extends TokenClaims = TokenClaims>(
  token: string,
  publicKey: CryptoKey | HybridSignPublicKey,
  options: VerifyTokenOptions,
): Promise<VerifiedToken<T>> {
  if (!options.algorithms || options.algorithms.length === 0) {
    throw new Error('verifyToken requires a non-empty list of pinned algorithms')
  }

  const parts = token.split('.')
  if (parts.length !== 3) {
    throw new Error('Malformed token: expected 3 dot-separated segments')
  }

  const header = JSON.parse(new TextDecoder().decode(b64urlDecode(parts[0]))) as TokenHeader
  if (!header || typeof header.alg !== 'string' || !options.algorithms.includes(header.alg as TokenAlgorithm)) {
    throw new Error(`Token algorithm "${String(header?.alg)}" is not in pinned algorithms [${options.algorithms.join(', ')}]`)
  }

  const signingBytes = new TextEncoder().encode(`${parts[0]}.${parts[1]}`)
  const sigBytes = b64urlDecode(parts[2])

  let valid = false
  if (header.alg === 'ECDSA-P384+ML-DSA-65' || header.alg === 'ECDSA-P384+ML-DSA-87') {
    if (!isHybridPublicKey(publicKey)) {
      throw new TypeError(`Algorithm ${header.alg} requires a HybridSignPublicKey`)
    }
    const { classical, postQuantum } = decodeHybridSigBytes(sigBytes)
    valid = await hybridVerify(
      signingBytes,
      { algorithm: header.alg, classical, postQuantum },
      publicKey,
    )
  }
  else if (header.alg === 'ML-DSA-44' || header.alg === 'ML-DSA-65' || header.alg === 'ML-DSA-87') {
    if (isHybridPublicKey(publicKey)) {
      throw new TypeError(`Algorithm ${header.alg} requires a CryptoKey`)
    }
    valid = await mlDsaVerify(signingBytes, sigBytes, publicKey, header.alg)
  }
  else if (header.alg === 'ES384') {
    if (isHybridPublicKey(publicKey)) {
      throw new TypeError('Algorithm ES384 requires an ECDSA P-384 CryptoKey')
    }
    valid = await p384Verify(signingBytes, sigBytes, publicKey)
  }
  else if (header.alg === 'EdDSA') {
    if (isHybridPublicKey(publicKey)) {
      throw new TypeError('Algorithm EdDSA requires an Ed25519 CryptoKey')
    }
    valid = await crypto.subtle.verify(
      { name: 'Ed25519' },
      publicKey,
      sigBytes as BufferSource,
      signingBytes as BufferSource,
    )
  }

  if (!valid) {
    throw new Error('Token signature verification failed')
  }

  const payload = JSON.parse(new TextDecoder().decode(b64urlDecode(parts[1]))) as T
  const now = options.nowSeconds ?? Math.floor(Date.now() / 1000)
  const tolerance = options.clockToleranceSeconds ?? 0

  if (payload.exp !== undefined && now - tolerance >= payload.exp) {
    throw new Error('Token has expired')
  }
  if (payload.nbf !== undefined && now + tolerance < payload.nbf) {
    throw new Error('Token is not yet valid (nbf)')
  }
  if (options.issuer !== undefined && payload.iss !== options.issuer) {
    throw new Error('Token issuer mismatch')
  }
  if (options.subject !== undefined && payload.sub !== options.subject) {
    throw new Error('Token subject mismatch')
  }
  if (options.audience !== undefined) {
    const aud = payload.aud
    const matched = Array.isArray(aud) ? aud.includes(options.audience) : aud === options.audience
    if (!matched) {
      throw new Error('Token audience mismatch')
    }
  }

  return { header, payload }
}
