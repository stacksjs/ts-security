/**
 * Advanced Random Number Generator implementation using the Fortuna algorithm.
 *
 * This implementation provides cryptographically-secure random bytes using
 * the Fortuna algorithm designed by Bruce Schneier and Niels Ferguson.
 * Fortuna is a cryptographically secure pseudo-random number generator (CSPRNG)
 * that is designed to be resistant to various attacks.
 *
 * Key features of this implementation:
 * 1. Uses AES-128 in counter mode as the underlying block cipher
 * 2. Collects entropy from multiple sources when available:
 *    - Native crypto API (window.crypto.getRandomValues)
 *    - System time and performance counters
 *    - Browser/environment state information
 *    - User input events (in browser environments)
 * 3. Implements automatic reseeding based on entropy pool accumulation
 *
 * Security considerations:
 * - In browser environments without native crypto support, initial entropy
 *   can be limited. The implementation attempts to gather entropy from
 *   available sources but may not be cryptographically secure until
 *   sufficient entropy is collected.
 * - In Node.js or secure contexts, it will use the native crypto API
 *   as the primary source of entropy.
 *
 * @author Dave Longley
 * @author Chris Breuer
 */

import type { ByteStringBuffer } from '.'
import { sha256 } from '@stacksjs/ts-hash'
import { _expandKey, _updateBlock } from 'ts-aes'

// Local implementation of ByteStringBuffer to avoid circular dependencies
class LocalByteStringBuffer {
  private data: string
  public read: number

  constructor(b: string | ArrayBuffer | Uint8Array = '') {
    this.data = ''
    this.read = 0

    if (typeof b === 'string') {
      this.data = b
    }
    else if (b instanceof ArrayBuffer || b instanceof Uint8Array) {
      const arr = b instanceof ArrayBuffer ? new Uint8Array(b) : b
      try {
        this.data = String.fromCharCode.apply(null, Array.from(arr))
      }
      catch (e) {
        for (let i = 0; i < arr.length; ++i) {
          this.putByte(arr[i])
        }
      }
    }
  }

  putByte(b: number): LocalByteStringBuffer {
    return this.putBytes(String.fromCharCode(b))
  }

  putBytes(bytes: string): LocalByteStringBuffer {
    this.data += bytes
    return this
  }

  putInt32(i: number): LocalByteStringBuffer {
    return this.putBytes(
      String.fromCharCode(i >> 24 & 0xFF)
      + String.fromCharCode(i >> 16 & 0xFF)
      + String.fromCharCode(i >> 8 & 0xFF)
      + String.fromCharCode(i & 0xFF),
    )
  }

  getInt32(): number {
    const rval = (
      this.data.charCodeAt(this.read) << 24
      | this.data.charCodeAt(this.read + 1) << 16
      | this.data.charCodeAt(this.read + 2) << 8
      | this.data.charCodeAt(this.read + 3))
    this.read += 4
    return rval
  }

  getBytes(): string {
    const rval = this.data.slice(this.read)
    this.read = this.data.length
    return rval
  }

  clear(): LocalByteStringBuffer {
    this.data = ''
    this.read = 0
    return this
  }
}

// Local implementation of createBuffer to avoid circular dependencies
function localCreateBuffer(b?: string | ArrayBuffer | Uint8Array): LocalByteStringBuffer {
  return new LocalByteStringBuffer(b)
}

// Define PRNG interface
export interface PRNG {
  getBytes: (count: number, callback?: (err: Error | null, bytes: string) => void) => void | string
  getBytesSync: (count: number) => string
  generate: (count: number, callback?: (err: Error | null, bytes: string) => void) => string
  collect: (bytes: string) => void
  collectInt: (num: number, bits: number) => void
  [key: string]: any // Allow indexing with string
}

export interface PRNGAes {
  formatKey: (key: string | number[] | ByteStringBuffer) => number[]
  formatSeed: (seed: string | number[] | ByteStringBuffer) => number[]
  cipher: (key: number[], seed: number[]) => string
  increment: (seed: number[]) => number[]
  get md(): any
}

interface ExtendedNavigator extends Navigator {
  [key: string]: any // Allow indexing with string
}

declare global {
  interface Window {
    crypto: Crypto
    msCrypto?: Crypto
  }
}

/**
 * The AES-based PRNG implementation used as the core generator.
 * This implementation uses AES-128 in counter mode, where the counter
 * is encrypted to produce random bytes. The key is regularly updated
 * using entropy from the system.
 */
export const prng_aes: PRNGAes = {
  formatKey(key: string | number[] | ByteStringBuffer): number[] {
    // convert the key into 32-bit integers
    const tmp = localCreateBuffer(key as string)
    const result = Array.from({ length: 4 }) as number[]
    result[0] = tmp.getInt32()
    result[1] = tmp.getInt32()
    result[2] = tmp.getInt32()
    result[3] = tmp.getInt32()

    // return the expanded key
    return _expandKey(result, false)
  },

  formatSeed(seed: string | number[] | ByteStringBuffer): number[] {
    // convert seed into 32-bit integers
    const tmp = localCreateBuffer(seed as string)
    const result = Array.from({ length: 4 }) as number[]
    result[0] = tmp.getInt32()
    result[1] = tmp.getInt32()
    result[2] = tmp.getInt32()
    result[3] = tmp.getInt32()

    return result
  },

  cipher(key: number[], seed: number[]): string {
    const output = Array.from({ length: 4 }) as number[]
    _updateBlock(key, seed, output, false)

    const buffer = localCreateBuffer()
    buffer.putInt32(output[0])
    buffer.putInt32(output[1])
    buffer.putInt32(output[2])
    buffer.putInt32(output[3])

    return buffer.getBytes()
  },

  increment(seed: number[]): number[] {
    // 128-bit unsigned big-endian counter increment with carry propagation
    for (let i = seed.length - 1; i >= 0; --i) {
      const next = ((seed[i] >>> 0) + 1) >>> 0
      seed[i] = next
      if (next !== 0) {
        break
      }
    }
    return seed
  },

  get md() {
    return sha256.create()
  }
}

const MAX_GET_RANDOM_VALUES_BYTES = 65536

/**
 * Fill a Uint8Array with cryptographically secure random bytes from the
 * runtime's native CSPRNG, chunking requests larger than 65536 bytes.
 * Fails closed if no CSPRNG is available.
 */
function getNativeRandomBytes(count: number): Uint8Array {
  const _global = typeof globalThis !== 'undefined' ? globalThis : {} as any
  const cryptoObj: Crypto | undefined = _global.crypto?.getRandomValues
    ? _global.crypto
    : _global.msCrypto?.getRandomValues
      ? _global.msCrypto
      : undefined

  if (!cryptoObj) {
    throw new Error('No cryptographic random number generator available.')
  }

  const out = new Uint8Array(count)
  for (let offset = 0; offset < count; offset += MAX_GET_RANDOM_VALUES_BYTES) {
    const chunkLen = Math.min(MAX_GET_RANDOM_VALUES_BYTES, count - offset)
    cryptoObj.getRandomValues(out.subarray(offset, offset + chunkLen))
  }
  return out
}

function uint8ArrayToBinaryString(bytes: Uint8Array): string {
  let out = ''
  const chunkSize = 0x8000
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const slice = bytes.subarray(i, i + chunkSize)
    out += String.fromCharCode.apply(null, Array.from(slice))
  }
  return out
}

/**
 * Creates a new instance of the PRNG.
 * This function initializes a new generator with its own state,
 * seeded from the runtime CSPRNG and any additionally collected entropy.
 *
 * @returns a new PRNG context
 */
export function spawnPrng(): PRNG {
  // Internal state
  let key: number[] = []
  let seed: number[] = []
  let seeded = false
  let time = 0
  let collected = 0
  const entropyPool = localCreateBuffer()

  function reseed(now: number): void {
    // Always mix fresh OS CSPRNG entropy (32 bytes) with any collected pool entropy
    const osEntropy = uint8ArrayToBinaryString(getNativeRandomBytes(32))
    const poolEntropy = entropyPool.getBytes()

    const keyMd = prng_aes.md
    keyMd.update(osEntropy)
    keyMd.update(poolEntropy)
    keyMd.update('ts-security-prng-key')
    const keyDigest = keyMd.digest().getBytes()

    const seedMd = prng_aes.md
    seedMd.update(keyDigest)
    seedMd.update(osEntropy)
    seedMd.update('ts-security-prng-seed')
    const seedDigest = seedMd.digest().getBytes()

    key = prng_aes.formatKey(keyDigest.slice(0, 16))
    seed = prng_aes.formatSeed(seedDigest.slice(0, 16))
    seeded = true
    time = now
    collected = 0
    entropyPool.clear()
  }

  const ctx: PRNG = {
    getBytes(count: number, callback?: (err: Error | null, bytes: string) => void): void | string {
      return ctx.generate(count, callback)
    },

    getBytesSync(count: number): string {
      return ctx.generate(count)
    },

    generate(count: number, callback?: (err: Error | null, bytes: string) => void): string {
      if (!Number.isFinite(count) || count <= 0) {
        if (callback)
          callback(null, '')
        return ''
      }

      const requested = Math.floor(count)

      // Reseed on first use, every 100ms, or when enough extra entropy is collected
      const now = Date.now()
      if (!seeded || now - time >= 100 || collected >= 32) {
        reseed(now)
      }

      // Generate fresh OS CSPRNG bytes and XOR with the internal PRNG stream
      // so output is always at least as strong as the native OS CSPRNG.
      const nativeBytes = getNativeRandomBytes(requested)
      let remaining = requested
      let prngBytes = ''
      while (remaining > 0) {
        seed = prng_aes.increment(seed)
        prngBytes += prng_aes.cipher(key, seed)
        remaining -= 16
      }

      const combined = new Uint8Array(requested)
      for (let i = 0; i < requested; ++i) {
        combined[i] = nativeBytes[i] ^ (prngBytes.charCodeAt(i) & 0xFF)
      }

      const bytes = uint8ArrayToBinaryString(combined)

      // Handle callback if provided
      if (callback)
        callback(null, bytes)

      return bytes
    },

    collect(bytes: string): void {
      if (!bytes)
        return

      entropyPool.putBytes(bytes)
      collected += bytes.length
    },

    collectInt(num: number, bits: number): void {
      const bytes = []
      for (let i = 0; i < bits; i += 8)
        bytes.push((num >> i) & 0xFF)

      this.collect(String.fromCharCode.apply(null, bytes))
    },
  }

  return ctx
}

// Get crypto implementation
export function getRandomValues(arr: Uint32Array): Uint32Array {
  const _window = typeof globalThis !== 'undefined' ? globalThis : {} as any

  if (_window.crypto?.getRandomValues)
    return _window.crypto.getRandomValues(arr)

  if (_window.msCrypto?.getRandomValues)
    return _window.msCrypto.getRandomValues(arr)

  throw new Error('No cryptographic random number generator available.')
}

// Expose PRNG spawning capability
export const createInstance: () => PRNG = spawnPrng

// Export the shared random API
export const random: PRNG = createInstance()

export function getBytes(count: number): string | void {
  return random.getBytes(count)
}

export function getBytesSync(count: number): string {
  return random.getBytesSync(count)
}
