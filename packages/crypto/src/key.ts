/**
 * Key generation and constant-time comparison utilities using native CSPRNG.
 */

const MAX_GET_RANDOM_VALUES_BYTES = 65536
const MAX_RANDOM_INT_RANGE = 2 ** 48

/**
 * Generate cryptographically secure random bytes.
 * Automatically chunks requests larger than 65,536 bytes.
 */
export function randomBytes(length: number): Uint8Array {
  if (!Number.isInteger(length) || length < 0) {
    throw new RangeError('length must be a non-negative integer')
  }

  const out = new Uint8Array(length)
  for (let offset = 0; offset < length; offset += MAX_GET_RANDOM_VALUES_BYTES) {
    const chunk = Math.min(MAX_GET_RANDOM_VALUES_BYTES, length - offset)
    crypto.getRandomValues(out.subarray(offset, offset + chunk))
  }
  return out
}

/**
 * Generate a random application key (default: 32 bytes / 256 bits).
 */
export function generateKey(length: number = 32): string {
  if (!Number.isInteger(length) || length <= 0) {
    throw new RangeError('Key length must be a positive integer')
  }
  const random = randomBytes(length)
  const base64 = Buffer.from(random).toString('base64')
  return `base64:${base64}`
}

/**
 * Generate a random hex string (default: 32 bytes = 64 hex chars).
 */
export function generateHex(length: number = 32): string {
  if (!Number.isInteger(length) || length <= 0) {
    throw new RangeError('Hex length must be a positive integer')
  }
  const random = randomBytes(length)
  return Buffer.from(random).toString('hex')
}

/**
 * Generate a random UUID v4.
 */
export function generateUUID(): string {
  return crypto.randomUUID()
}

/**
 * Generate an unbiased cryptographically secure random integer between
 * `min` and `max` (inclusive). Supports ranges up to 2^48.
 */
export function randomInt(min: number, max: number): number {
  if (!Number.isSafeInteger(min) || !Number.isSafeInteger(max)) {
    throw new RangeError('min and max must be safe integers')
  }
  if (min > max) {
    throw new RangeError('min must be less than or equal to max')
  }
  if (min === max) {
    return min
  }

  const range = max - min + 1
  if (range > MAX_RANDOM_INT_RANGE) {
    throw new RangeError(`Range (${range}) exceeds maximum supported range (${MAX_RANDOM_INT_RANGE})`)
  }

  const bytesNeeded = Math.ceil(Math.log2(range) / 8)
  const maxSpace = 256 ** bytesNeeded
  const maxValid = Math.floor(maxSpace / range) * range - 1

  let randomValue: number
  do {
    const bytes = crypto.getRandomValues(new Uint8Array(bytesNeeded))
    randomValue = 0
    for (let i = 0; i < bytesNeeded; i++) {
      randomValue = randomValue * 256 + bytes[i]
    }
  } while (randomValue > maxValid)

  return min + (randomValue % range)
}

/**
 * Constant-time equality comparison for strings or Uint8Arrays.
 * Prevents timing side-channel leaks when comparing secrets, tokens, or HMACs.
 */
export function constantTimeEqual(a: string | Uint8Array, b: string | Uint8Array): boolean {
  const encoder = new TextEncoder()
  const aBytes = typeof a === 'string' ? encoder.encode(a) : a
  const bBytes = typeof b === 'string' ? encoder.encode(b) : b

  const lenMismatch = aBytes.length !== bBytes.length ? 1 : 0
  const target = lenMismatch ? aBytes : bBytes

  let diff = lenMismatch
  for (let i = 0; i < aBytes.length; i++) {
    diff |= aBytes[i] ^ target[i]
  }
  return diff === 0
}
