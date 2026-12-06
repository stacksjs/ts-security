/**
 * Application Authentication Primitives:
 * - RFC 4226 HOTP & RFC 6238 TOTP (SHA-1, SHA-256, SHA-512) with constant-time verification
 * - Replay-protected Webhook signing & verification (`t=<unix>,v1=<hex>`)
 * - Stateless session-bound HMAC CSRF tokens
 */

import { hmac } from './hash'
import { constantTimeEqual, randomBytes } from './key'

export type TotpAlgorithm = 'SHA-1' | 'SHA-256' | 'SHA-512'

export interface TotpOptions {
  /** Hash algorithm (default: 'SHA-1' for authenticator app compatibility; 'SHA-256'/'SHA-512' supported). */
  algorithm?: TotpAlgorithm
  /** Number of digits (6 or 8, default: 6). */
  digits?: 6 | 8
  /** Time step period in seconds (default: 30). */
  period?: number
  /** Override current timestamp in milliseconds (primarily for testing). */
  timestampMs?: number
}

export interface VerifyTotpOptions extends TotpOptions {
  /** Number of time steps to check on either side of current step (default: 1). */
  window?: number
}

export interface TotpUriOptions {
  secret: string
  issuer: string
  accountName: string
  algorithm?: TotpAlgorithm
  digits?: 6 | 8
  period?: number
}

export interface WebhookSignOptions {
  /** HMAC algorithm (default: 'sha256'; pass 'sha384' for CNSA 2.0 alignment). */
  algorithm?: 'sha256' | 'sha384' | 'sha512'
  /** Unix timestamp in seconds (default: current time). */
  timestampSeconds?: number
}

export interface WebhookVerifyOptions {
  /** HMAC algorithm (must match signer; default: 'sha256'). */
  algorithm?: 'sha256' | 'sha384' | 'sha512'
  /** Maximum allowed age of the webhook signature in seconds (default: 300). */
  maxAgeSeconds?: number
  /** Override current unix timestamp in seconds. */
  nowSeconds?: number
}

// ---------------------------------------------------------------------------
// RFC 4648 Base32 (for TOTP secrets)
// ---------------------------------------------------------------------------

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'

function base32Encode(bytes: Uint8Array): string {
  let bits = 0
  let value = 0
  let output = ''
  for (let i = 0; i < bytes.length; i++) {
    value = (value << 8) | bytes[i]
    bits += 8
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 0x1F]
      bits -= 5
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 0x1F]
  }
  return output
}

function base32Decode(input: string): Uint8Array {
  const clean = input.toUpperCase().replace(/[\s=-]+/g, '')
  let bits = 0
  let value = 0
  const out: number[] = []
  for (let i = 0; i < clean.length; i++) {
    const idx = BASE32_ALPHABET.indexOf(clean[i])
    if (idx === -1) {
      throw new Error(`Invalid Base32 character: "${clean[i]}"`)
    }
    value = (value << 5) | idx
    bits += 5
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xFF)
      bits -= 8
    }
  }
  return new Uint8Array(out)
}

function normalizeSecretBytes(secret: string | Uint8Array): Uint8Array {
  return typeof secret === 'string' ? base32Decode(secret) : secret
}

// ---------------------------------------------------------------------------
// RFC 4226 HOTP & RFC 6238 TOTP
// ---------------------------------------------------------------------------

/**
 * Generate a cryptographically random Base32-encoded TOTP secret
 * (default: 20 bytes / 160 bits; pass 32 for 256-bit SHA-256 secrets).
 */
export function generateTotpSecret(byteLength: number = 20): string {
  if (!Number.isInteger(byteLength) || byteLength < 16) {
    throw new RangeError('TOTP secret must be at least 16 bytes (128 bits)')
  }
  return base32Encode(randomBytes(byteLength))
}

/**
 * Compute an RFC 4226 HOTP code for a given counter.
 */
export async function generateHotp(
  secret: string | Uint8Array,
  counter: number | bigint,
  options?: { algorithm?: TotpAlgorithm, digits?: 6 | 8 },
): Promise<string> {
  const algorithm = options?.algorithm ?? 'SHA-1'
  const digits = options?.digits ?? 6
  const keyBytes = normalizeSecretBytes(secret)

  const counterBuf = new Uint8Array(8)
  let c = typeof counter === 'bigint' ? counter : BigInt(counter)
  for (let i = 7; i >= 0; i--) {
    counterBuf[i] = Number(c & 0xFFn)
    c >>= 8n
  }

  const key = await crypto.subtle.importKey(
    'raw',
    keyBytes as BufferSource,
    { name: 'HMAC', hash: algorithm },
    false,
    ['sign'],
  )
  const mac = new Uint8Array(await crypto.subtle.sign('HMAC', key, counterBuf))

  // Dynamic truncation (RFC 4226 §5.4)
  const offset = mac[mac.length - 1] & 0x0F
  const binCode = ((mac[offset] & 0x7F) << 24)
    | ((mac[offset + 1] & 0xFF) << 16)
    | ((mac[offset + 2] & 0xFF) << 8)
    | (mac[offset + 3] & 0xFF)

  const mod = 10 ** digits
  return String(binCode % mod).padStart(digits, '0')
}

/**
 * Compute an RFC 6238 TOTP code.
 */
export async function generateTotp(
  secret: string | Uint8Array,
  options?: TotpOptions,
): Promise<string> {
  const period = options?.period ?? 30
  const nowMs = options?.timestampMs ?? Date.now()
  const step = Math.floor(nowMs / 1000 / period)
  return await generateHotp(secret, step, options)
}

/**
 * Verify a TOTP code in constant time across `[-window, +window]` time steps.
 */
export async function verifyTotp(
  token: string,
  secret: string | Uint8Array,
  options?: VerifyTotpOptions,
): Promise<{ valid: boolean, delta: number | null }> {
  const digits = options?.digits ?? 6
  const period = options?.period ?? 30
  const window = options?.window ?? 1
  const nowMs = options?.timestampMs ?? Date.now()
  const currentStep = Math.floor(nowMs / 1000 / period)

  const normalizedToken = token.trim()
  if (normalizedToken.length !== digits || !/^\d+$/.test(normalizedToken)) {
    return { valid: false, delta: null }
  }

  let matchedDelta: number | null = null
  for (let delta = -window; delta <= window; delta++) {
    const candidate = await generateHotp(secret, currentStep + delta, options)
    if (constantTimeEqual(candidate, normalizedToken) && matchedDelta === null) {
      matchedDelta = delta
    }
  }

  return { valid: matchedDelta !== null, delta: matchedDelta }
}

/**
 * Build a standard `otpauth://totp/...` provisioning URI for QR code enrollment.
 */
export function createTotpUri(options: TotpUriOptions): string {
  const algorithm = (options.algorithm ?? 'SHA-1').replace('-', '')
  const digits = options.digits ?? 6
  const period = options.period ?? 30
  const label = `${encodeURIComponent(options.issuer)}:${encodeURIComponent(options.accountName)}`
  const params = new URLSearchParams({
    secret: options.secret.toUpperCase().replace(/\s+/g, ''),
    issuer: options.issuer,
    algorithm,
    digits: String(digits),
    period: String(period),
  })
  return `otpauth://totp/${label}?${params.toString()}`
}

// ---------------------------------------------------------------------------
// Replay-Protected Signed Webhooks (`t=<unix>,v1=<hex>`)
// ---------------------------------------------------------------------------

/**
 * Sign a webhook payload with a timestamp to prevent tampering and replay attacks.
 * Returns a header value formatted as `t=<unix>,v1=<hmac-hex>`.
 */
export function signWebhook(
  payload: string | Uint8Array,
  secret: string | Uint8Array,
  options?: WebhookSignOptions,
): string {
  const algorithm = options?.algorithm ?? 'sha256'
  const ts = options?.timestampSeconds ?? Math.floor(Date.now() / 1000)
  const payloadStr = typeof payload === 'string' ? payload : new TextDecoder().decode(payload)
  const sig = hmac(`${ts}.${payloadStr}`, secret, algorithm, 'hex')
  return `t=${ts},v1=${sig}`
}

/**
 * Verify a webhook signature header (`t=<unix>,v1=<hmac-hex>`) in constant time
 * and enforce timestamp freshness within `maxAgeSeconds` (default: 300s).
 */
export function verifyWebhook(
  payload: string | Uint8Array,
  signatureHeader: string,
  secret: string | Uint8Array,
  options?: WebhookVerifyOptions,
): boolean {
  const algorithm = options?.algorithm ?? 'sha256'
  const maxAge = options?.maxAgeSeconds ?? 300
  const now = options?.nowSeconds ?? Math.floor(Date.now() / 1000)

  let tsStr: string | undefined
  const signatures: string[] = []
  for (const part of signatureHeader.split(',')) {
    const eq = part.indexOf('=')
    if (eq === -1) continue
    const k = part.slice(0, eq).trim()
    const v = part.slice(eq + 1).trim()
    if (k === 't') tsStr = v
    else if (k === 'v1') signatures.push(v)
  }

  if (!tsStr || !/^\d+$/.test(tsStr) || signatures.length === 0) {
    return false
  }

  const ts = Number.parseInt(tsStr, 10)
  if (Math.abs(now - ts) > maxAge) {
    return false
  }

  const payloadStr = typeof payload === 'string' ? payload : new TextDecoder().decode(payload)
  const expected = hmac(`${ts}.${payloadStr}`, secret, algorithm, 'hex')

  let anyValid = false
  for (const candidate of signatures) {
    if (constantTimeEqual(expected, candidate)) {
      anyValid = true
    }
  }
  return anyValid
}

// ---------------------------------------------------------------------------
// Stateless Session-Bound HMAC CSRF Tokens
// ---------------------------------------------------------------------------

/**
 * Create a stateless CSRF token cryptographically bound to a session ID:
 * `<random-nonce-hex>.<hmac-sha256-hex>`.
 */
export function createCsrfToken(
  sessionId: string,
  secret: string | Uint8Array,
  algorithm: 'sha256' | 'sha384' = 'sha256',
): string {
  if (!sessionId) {
    throw new Error('sessionId is required to bind a CSRF token')
  }
  const nonce = Buffer.from(randomBytes(16)).toString('hex')
  const mac = hmac(`csrf:v1:${sessionId}:${nonce}`, secret, algorithm, 'hex')
  return `${nonce}.${mac}`
}

/**
 * Verify a stateless CSRF token bound to `sessionId` in constant time.
 */
export function verifyCsrfToken(
  token: string,
  sessionId: string,
  secret: string | Uint8Array,
  algorithm: 'sha256' | 'sha384' = 'sha256',
): boolean {
  if (!token || !sessionId) {
    return false
  }
  const dot = token.indexOf('.')
  if (dot <= 0 || dot !== token.lastIndexOf('.')) {
    return false
  }
  const nonce = token.slice(0, dot)
  const providedMac = token.slice(dot + 1)
  if (!/^[0-9a-f]{32}$/i.test(nonce)) {
    return false
  }
  const expectedMac = hmac(`csrf:v1:${sessionId}:${nonce}`, secret, algorithm, 'hex')
  return constantTimeEqual(expectedMac, providedMac)
}
