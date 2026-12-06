/**
 * HTTP Security Headers & Content-Security-Policy (CSP) Nonce Builder.
 *
 * Provides hardened OWASP-aligned response headers with built-in CRLF header
 * injection protection and W3C CSP Level 3 cryptographic nonces (>= 128 bits).
 */

export interface HstsOptions {
  /** Max-Age in seconds (default: 63072000 = 2 years, required for HSTS preload). */
  maxAge?: number
  /** Include all subdomains (default: true). */
  includeSubDomains?: boolean
  /** Emit preload directive (default: true). */
  preload?: boolean
}

export type CspDirectiveValue = string | string[] | boolean | undefined

export interface CspDirectives {
  'default-src'?: CspDirectiveValue
  'script-src'?: CspDirectiveValue
  'style-src'?: CspDirectiveValue
  'img-src'?: CspDirectiveValue
  'font-src'?: CspDirectiveValue
  'connect-src'?: CspDirectiveValue
  'media-src'?: CspDirectiveValue
  'object-src'?: CspDirectiveValue
  'frame-src'?: CspDirectiveValue
  'frame-ancestors'?: CspDirectiveValue
  'base-uri'?: CspDirectiveValue
  'form-action'?: CspDirectiveValue
  'upgrade-insecure-requests'?: boolean
  'report-to'?: CspDirectiveValue
  'report-uri'?: CspDirectiveValue
  [directive: string]: CspDirectiveValue
}

export interface CspBuilderOptions {
  /** Directive overrides merged onto the strict default policy. */
  directives?: CspDirectives
  /** Cryptographic nonce from `generateCspNonce()` to attach to script-src/style-src. */
  nonce?: string
  /** Add `'strict-dynamic'` to `script-src` when `nonce` is set (default: false). */
  strictDynamic?: boolean
  /** Emit `Content-Security-Policy-Report-Only` instead of enforcing (default: false). */
  reportOnly?: boolean
}

export interface SecurityHeadersOptions {
  /** Strict-Transport-Security config or `false` to omit. */
  hsts?: false | HstsOptions
  /** Content-Security-Policy config, raw policy string, or `false` to omit. */
  csp?: false | string | CspBuilderOptions
  /** X-Frame-Options value or `false` to omit (default: `'DENY'`). */
  frameOptions?: false | 'DENY' | 'SAMEORIGIN'
  /** Emit `X-Content-Type-Options: nosniff` (default: true). */
  contentTypeOptions?: boolean
  /** Referrer-Policy value or `false` to omit (default: `'strict-origin-when-cross-origin'`). */
  referrerPolicy?: false | string
  /** Permissions-Policy map or `false` to omit. */
  permissionsPolicy?: false | Record<string, string | string[]>
  /** Cross-Origin-Opener-Policy or `false` to omit (default: `'same-origin'`). */
  coop?: false | 'same-origin' | 'same-origin-allow-popups' | 'unsafe-none'
  /** Cross-Origin-Resource-Policy or `false` to omit (default: `'same-origin'`). */
  corp?: false | 'same-origin' | 'same-site' | 'cross-origin'
  /** Cross-Origin-Embedder-Policy or `false` to omit (default: `false`). */
  coep?: false | 'require-corp' | 'credentialless' | 'unsafe-none'
  /** X-DNS-Prefetch-Control or `false` to omit (default: `'off'`). */
  dnsPrefetchControl?: false | 'off' | 'on'
}

const CSP_SELF = '\'self\''
const CSP_NONE = '\'none\''
const CSP_STRICT_DYNAMIC = '\'strict-dynamic\''

const DEFAULT_PERMISSIONS_POLICY: Record<string, string[]> = {
  camera: [],
  microphone: [],
  geolocation: [],
  payment: [],
  usb: [],
}

function assertNoHeaderInjection(label: string, value: string): void {
  if (/[\r\n\0]/.test(value)) {
    throw new Error(`Invalid header value for "${label}": CR, LF, and NUL bytes are prohibited`)
  }
}

/**
 * Generate a W3C CSP Level 3 cryptographic nonce (base64-encoded CSPRNG bytes).
 * Requires at least 16 bytes (128 bits of entropy).
 */
export function generateCspNonce(byteLength = 16): string {
  if (!Number.isInteger(byteLength) || byteLength < 16) {
    throw new Error('CSP nonce must be at least 16 bytes (128 bits of entropy)')
  }
  const bytes = crypto.getRandomValues(new Uint8Array(byteLength))
  return Buffer.from(bytes).toString('base64')
}

function normalizeDirectiveTokens(value: CspDirectiveValue): string[] | boolean | undefined {
  if (value === undefined || typeof value === 'boolean') {
    return value
  }
  if (typeof value === 'string') {
    return value.trim().length > 0 ? [value.trim()] : []
  }
  return value.map(v => v.trim()).filter(Boolean)
}

/**
 * Build a hardened `Content-Security-Policy` header string with optional per-request
 * cryptographic nonce and automatic header-injection validation.
 */
export function buildContentSecurityPolicy(options: CspBuilderOptions = {}): string {
  const merged: Record<string, CspDirectiveValue> = {
    'default-src': [CSP_SELF],
    'base-uri': [CSP_SELF],
    'object-src': [CSP_NONE],
    'frame-ancestors': [CSP_NONE],
    'form-action': [CSP_SELF],
    'upgrade-insecure-requests': true,
    ...options.directives,
  }

  if (options.nonce !== undefined) {
    if (!/^[A-Za-z0-9+/=_-]{16,}$/.test(options.nonce)) {
      throw new Error('Invalid CSP nonce format')
    }
    const nonceToken = `'nonce-${options.nonce}'`

    const scriptTokens = normalizeDirectiveTokens(merged['script-src'] ?? [CSP_SELF])
    if (Array.isArray(scriptTokens) && !scriptTokens.includes(CSP_NONE)) {
      const next = [...scriptTokens, nonceToken]
      if (options.strictDynamic && !next.includes(CSP_STRICT_DYNAMIC)) {
        next.push(CSP_STRICT_DYNAMIC)
      }
      merged['script-src'] = next
    }

    const styleTokens = normalizeDirectiveTokens(merged['style-src'] ?? [CSP_SELF])
    if (Array.isArray(styleTokens) && !styleTokens.includes(CSP_NONE)) {
      merged['style-src'] = [...styleTokens, nonceToken]
    }
  }

  const parts: string[] = []
  for (const [directive, rawValue] of Object.entries(merged)) {
    if (!/^[a-z0-9-]+$/i.test(directive)) {
      throw new Error(`Invalid CSP directive name: "${directive}"`)
    }
    const normalized = normalizeDirectiveTokens(rawValue)
    if (normalized === undefined || normalized === false) {
      continue
    }
    if (normalized === true) {
      parts.push(directive)
      continue
    }
    if (normalized.length === 0) {
      continue
    }
    for (const token of normalized) {
      assertNoHeaderInjection(`CSP ${directive}`, token)
      if (token.includes(';')) {
        throw new Error(`CSP token in "${directive}" must not contain ";"`)
      }
    }
    parts.push(`${directive} ${normalized.join(' ')}`)
  }

  return parts.join('; ')
}

function buildPermissionsPolicy(policy: Record<string, string | string[]>): string {
  const entries: string[] = []
  for (const [feature, allowlist] of Object.entries(policy)) {
    if (!/^[a-z0-9-]+$/i.test(feature)) {
      throw new Error(`Invalid Permissions-Policy feature: "${feature}"`)
    }
    if (typeof allowlist === 'string') {
      assertNoHeaderInjection(`Permissions-Policy ${feature}`, allowlist)
      entries.push(`${feature}=${allowlist}`)
    }
    else {
      for (const item of allowlist) {
        assertNoHeaderInjection(`Permissions-Policy ${feature}`, item)
      }
      entries.push(`${feature}=(${allowlist.join(' ')})`)
    }
  }
  return entries.join(', ')
}

/**
 * Create a hardened map of HTTP security headers suitable for Bun/Web/Node servers.
 */
export function createSecurityHeaders(options: SecurityHeadersOptions = {}): Record<string, string> {
  const headers: Record<string, string> = {}

  if (options.hsts !== false) {
    const maxAge = options.hsts?.maxAge ?? 63072000
    if (!Number.isInteger(maxAge) || maxAge < 0) {
      throw new Error('HSTS maxAge must be a non-negative integer')
    }
    const hstsParts = [`max-age=${maxAge}`]
    if (options.hsts?.includeSubDomains !== false) {
      hstsParts.push('includeSubDomains')
    }
    if (options.hsts?.preload !== false) {
      hstsParts.push('preload')
    }
    headers['Strict-Transport-Security'] = hstsParts.join('; ')
  }

  if (options.csp !== false) {
    if (typeof options.csp === 'string') {
      assertNoHeaderInjection('Content-Security-Policy', options.csp)
      headers['Content-Security-Policy'] = options.csp
    }
    else {
      const cspOpts = options.csp ?? {}
      const headerName = cspOpts.reportOnly
        ? 'Content-Security-Policy-Report-Only'
        : 'Content-Security-Policy'
      headers[headerName] = buildContentSecurityPolicy(cspOpts)
    }
  }

  if (options.contentTypeOptions !== false) {
    headers['X-Content-Type-Options'] = 'nosniff'
  }

  if (options.frameOptions !== false) {
    headers['X-Frame-Options'] = options.frameOptions ?? 'DENY'
  }

  if (options.referrerPolicy !== false) {
    const policy = options.referrerPolicy ?? 'strict-origin-when-cross-origin'
    assertNoHeaderInjection('Referrer-Policy', policy)
    headers['Referrer-Policy'] = policy
  }

  if (options.permissionsPolicy !== false) {
    headers['Permissions-Policy'] = buildPermissionsPolicy(
      options.permissionsPolicy ?? DEFAULT_PERMISSIONS_POLICY,
    )
  }

  if (options.coop !== false) {
    headers['Cross-Origin-Opener-Policy'] = options.coop ?? 'same-origin'
  }

  if (options.corp !== false) {
    headers['Cross-Origin-Resource-Policy'] = options.corp ?? 'same-origin'
  }

  if (options.coep) {
    headers['Cross-Origin-Embedder-Policy'] = options.coep
  }

  if (options.dnsPrefetchControl !== false) {
    headers['X-DNS-Prefetch-Control'] = options.dnsPrefetchControl ?? 'off'
  }

  return headers
}

/**
 * Apply hardened HTTP security headers onto an existing Web `Headers` instance
 * without overwriting headers already explicitly set on it (unless `overwrite` is true).
 */
export function applySecurityHeaders(
  headers: Headers,
  options: SecurityHeadersOptions = {},
  overwrite = false,
): Headers {
  const secHeaders = createSecurityHeaders(options)
  for (const [name, value] of Object.entries(secHeaders)) {
    if (overwrite || !headers.has(name)) {
      headers.set(name, value)
    }
  }
  return headers
}
