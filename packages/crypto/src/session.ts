/**
 * Authenticated Encrypted Sessions (`AES-256-GCM` + `HKDF-SHA-384`) &
 * RFC 6265bis Hardened Cookie Serialization.
 *
 * Unlike signed JWTs whose payload is readable plaintext, sealed sessions
 * encrypt and authenticate the payload with per-token HKDF-SHA-384 key
 * derivation, purpose-bound AAD, expiration checks, and seamless key rotation.
 */

import { hkdf } from './encrypt'
import { randomBytes } from './key'
import { wipeBytes } from './vault'

export interface SealSessionOptions {
  /** Session lifetime in seconds (default: 3600 = 1 hour). */
  ttlSeconds?: number
  /** Domain-separation purpose bound into AAD (default: `'session'`). */
  purpose?: string
  /** Optional current Unix timestamp in seconds (defaults to `Date.now() / 1000`). */
  nowSeconds?: number
}

export interface UnsealSessionOptions {
  /** Expected purpose (default: `'session'`). Must match the seal purpose. */
  purpose?: string
  /** Allowed clock skew in seconds (default: 0). */
  clockToleranceSeconds?: number
  /** Optional current Unix timestamp in seconds. */
  nowSeconds?: number
}

export interface UnsealedSession<T = unknown> {
  data: T
  iat: number
  exp: number
}

export interface SecureCookieOptions {
  /** Max-Age in seconds. */
  maxAge?: number
  /** Explicit Expires date. */
  expires?: Date
  /** Cookie Path (default: `'/'`). */
  path?: string
  /** Optional Domain attribute (prohibited when using `__Host-` prefix). */
  domain?: string
  /** Require HTTPS (default: true). */
  secure?: boolean
  /** Prevent JavaScript `document.cookie` access (default: true). */
  httpOnly?: boolean
  /** SameSite policy (default: `'Lax'`). `'None'` requires `secure: true`. */
  sameSite?: 'Strict' | 'Lax' | 'None'
  /** CHIPS Partitioned attribute (default: false). */
  partitioned?: boolean
}

const SALT_LEN = 16
const IV_LEN = 12
const MIN_SECRET_BYTES = 16

function toSecretBytes(secret: string | Uint8Array): Uint8Array {
  const bytes = typeof secret === 'string' ? new TextEncoder().encode(secret) : secret
  if (bytes.length < MIN_SECRET_BYTES) {
    throw new Error(`Session secret must be at least ${MIN_SECRET_BYTES} bytes (32+ bytes recommended)`)
  }
  return bytes
}

function toBase64Url(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

function fromBase64Url(input: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]+$/.test(input)) {
    throw new Error('Invalid base64url token encoding')
  }
  const padded = input.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (input.length % 4)) % 4)
  return new Uint8Array(Buffer.from(padded, 'base64'))
}

/**
 * Seal a JSON-serializable session payload into a compact, authenticated,
 * encrypted token (`s1.<base64url>`). Uses `HKDF-SHA-384` + `AES-256-GCM`
 * with purpose-bound AAD.
 */
export async function sealSession(
  data: unknown,
  secret: string | Uint8Array,
  options: SealSessionOptions = {},
): Promise<string> {
  const ttlSeconds = options.ttlSeconds ?? 3600
  if (!Number.isFinite(ttlSeconds) || ttlSeconds <= 0) {
    throw new RangeError('ttlSeconds must be a positive number')
  }
  const purpose = options.purpose ?? 'session'
  const iat = Math.floor(options.nowSeconds ?? Date.now() / 1000)
  const exp = iat + Math.floor(ttlSeconds)

  const secretBytes = toSecretBytes(secret)
  const salt = randomBytes(SALT_LEN)
  const iv = randomBytes(IV_LEN)
  const aad = new TextEncoder().encode(`ts-security:s1|${purpose}`)
  const derivedKey = await hkdf(secretBytes, {
    salt,
    info: `ts-security:session:v1:${purpose}`,
    length: 32,
    hash: 'SHA-384',
  })

  try {
    const aesKey = await crypto.subtle.importKey('raw', derivedKey as BufferSource, { name: 'AES-GCM' }, false, ['encrypt'])
    const plaintext = new TextEncoder().encode(JSON.stringify({ iat, exp, data }))
    const ct = new Uint8Array(
      await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv: iv as BufferSource, additionalData: aad as BufferSource },
        aesKey,
        plaintext as BufferSource,
      ),
    )

    const wire = new Uint8Array(SALT_LEN + IV_LEN + ct.length)
    wire.set(salt, 0)
    wire.set(iv, SALT_LEN)
    wire.set(ct, SALT_LEN + IV_LEN)
    return `s1.${toBase64Url(wire)}`
  }
  finally {
    wipeBytes(derivedKey)
  }
}

/**
 * Unseal and verify a session token produced by `sealSession()`.
 * Accepts a single secret or an ordered array of secrets `[current, previous]`
 * for zero-downtime key rotation.
 */
export async function unsealSession<T = unknown>(
  token: string,
  secrets: string | Uint8Array | Array<string | Uint8Array>,
  options: UnsealSessionOptions = {},
): Promise<UnsealedSession<T>> {
  if (!token || !token.startsWith('s1.')) {
    throw new Error('Invalid sealed session token prefix')
  }
  const wire = fromBase64Url(token.slice(3))
  if (wire.length < SALT_LEN + IV_LEN + 17) {
    throw new Error('Sealed session token is truncated')
  }

  const salt = wire.subarray(0, SALT_LEN)
  const iv = wire.subarray(SALT_LEN, SALT_LEN + IV_LEN)
  const ct = wire.subarray(SALT_LEN + IV_LEN)
  const purpose = options.purpose ?? 'session'
  const aad = new TextEncoder().encode(`ts-security:s1|${purpose}`)

  const keyList = Array.isArray(secrets) ? secrets : [secrets]
  if (keyList.length === 0) {
    throw new Error('At least one secret is required to unseal session')
  }

  let plaintextBytes: Uint8Array | null = null
  for (const candidate of keyList) {
    const secretBytes = toSecretBytes(candidate)
    const derivedKey = await hkdf(secretBytes, {
    salt,
    info: `ts-security:session:v1:${purpose}`,
    length: 32,
    hash: 'SHA-384',
  })
    try {
      const aesKey = await crypto.subtle.importKey('raw', derivedKey as BufferSource, { name: 'AES-GCM' }, false, ['decrypt'])
      const dec = await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: iv as BufferSource, additionalData: aad as BufferSource },
        aesKey,
        ct as BufferSource,
      )
      plaintextBytes = new Uint8Array(dec)
      break
    }
    catch {
      // Try next rotation secret
    }
    finally {
      wipeBytes(derivedKey)
    }
  }

  if (!plaintextBytes) {
    throw new Error('Failed to decrypt or authenticate session token')
  }

  const parsed = JSON.parse(new TextDecoder().decode(plaintextBytes)) as {
    iat: number
    exp: number
    data: T
  }
  const now = Math.floor(options.nowSeconds ?? Date.now() / 1000)
  const tolerance = options.clockToleranceSeconds ?? 0
  if (typeof parsed.exp !== 'number' || now > parsed.exp + tolerance) {
    throw new Error('Sealed session token has expired')
  }

  return {
    data: parsed.data,
    iat: parsed.iat,
    exp: parsed.exp,
  }
}

/**
 * Serialize a hardened `Set-Cookie` header value with secure defaults
 * (`HttpOnly; Secure; SameSite=Lax; Path=/`) and RFC 6265bis prefix invariant checks
 * for `__Host-` and `__Secure-` cookies.
 */
export function serializeSecureCookie(
  name: string,
  value: string,
  options: SecureCookieOptions = {},
): string {
  if (!/^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/.test(name)) {
    throw new Error(`Invalid cookie name: "${name}"`)
  }
  if (/[\r\n\0;,\s"\\]/.test(value)) {
    throw new Error('Invalid cookie value: prohibited control or separator characters')
  }

  const secure = options.secure ?? true
  const httpOnly = options.httpOnly ?? true
  const sameSite = options.sameSite ?? 'Lax'
  const path = options.path ?? '/'

  if (sameSite === 'None' && !secure) {
    throw new Error('Cookies with SameSite=None must also set secure: true')
  }
  if (name.startsWith('__Secure-') && !secure) {
    throw new Error('Cookies with "__Secure-" prefix must set secure: true')
  }
  if (name.startsWith('__Host-')) {
    if (!secure || path !== '/' || options.domain !== undefined) {
      throw new Error('Cookies with "__Host-" prefix must set secure: true, path: "/", and omit domain')
    }
  }
  if (/[\r\n\0;]/.test(path)) {
    throw new Error('Invalid cookie path')
  }

  const parts = [`${name}=${value}`, `Path=${path}`]

  if (options.domain !== undefined) {
    if (/[\r\n\0;\s]/.test(options.domain)) {
      throw new Error('Invalid cookie domain')
    }
    parts.push(`Domain=${options.domain}`)
  }
  if (options.maxAge !== undefined) {
    if (!Number.isInteger(options.maxAge)) {
      throw new RangeError('Cookie maxAge must be an integer')
    }
    parts.push(`Max-Age=${options.maxAge}`)
  }
  if (options.expires !== undefined) {
    if (Number.isNaN(options.expires.getTime())) {
      throw new RangeError('Cookie expires must be a valid Date')
    }
    parts.push(`Expires=${options.expires.toUTCString()}`)
  }
  if (httpOnly) {
    parts.push('HttpOnly')
  }
  if (secure) {
    parts.push('Secure')
  }
  parts.push(`SameSite=${sameSite}`)
  if (options.partitioned) {
    if (!secure) {
      throw new Error('Partitioned cookies must set secure: true')
    }
    parts.push('Partitioned')
  }

  return parts.join('; ')
}

/**
 * Safely parse an incoming HTTP `Cookie` request header into a key-value map.
 */
export function parseCookies(cookieHeader: string | null | undefined): Record<string, string> {
  const result: Record<string, string> = Object.create(null)
  if (!cookieHeader) {
    return result
  }
  for (const pair of cookieHeader.split(';')) {
    const eq = pair.indexOf('=')
    if (eq <= 0) continue
    const key = pair.slice(0, eq).trim()
    const val = pair.slice(eq + 1).trim()
    if (key && key !== '__proto__' && key !== 'constructor' && key !== 'prototype') {
      result[key] = val
    }
  }
  return result
}
