/**
 * STREAM Chunked Authenticated Encryption (`AES-256-GCM`).
 *
 * Implements the Hoang–Reyhanitabar–Rogaway–Vizár STREAM construction for
 * large files and Web Streams (`TransformStream`):
 * - Header (16 bytes): `"TSST"` magic (4) + version `0x01` (1) + chunkSize BE (4) + noncePrefix (7)
 * - Per-chunk 12-byte GCM nonce: `noncePrefix(7) || chunkIndexUint32BE(4) || isFinal(0x00|0x01)`
 * - Prevents chunk reordering, duplication, dropping, and stream truncation attacks.
 */

export interface StreamEncryptOptions {
  /** Plaintext bytes per chunk (default: 65536 = 64 KiB; range: 1024..16777216). */
  chunkSize?: number
  /** Optional Additional Authenticated Data bound to every chunk. */
  additionalData?: string | Uint8Array
}

export interface StreamDecryptOptions {
  /** Must match the AAD passed during encryption, if any. */
  additionalData?: string | Uint8Array
}

const STREAM_MAGIC = new Uint8Array([0x54, 0x53, 0x53, 0x54]) // "TSST"
const STREAM_VERSION = 0x01
const STREAM_HEADER_LEN = 16
const NONCE_PREFIX_LEN = 7
const GCM_TAG_LEN = 16
const DEFAULT_CHUNK_SIZE = 65536
const MIN_CHUNK_SIZE = 1024
const MAX_CHUNK_SIZE = 16 * 1024 * 1024

function toBytes(data?: string | Uint8Array): Uint8Array {
  if (data === undefined) return new Uint8Array(0)
  return typeof data === 'string' ? new TextEncoder().encode(data) : data
}

function concatUint8(...parts: Uint8Array[]): Uint8Array {
  let total = 0
  for (const p of parts) total += p.length
  const out = new Uint8Array(total)
  let offset = 0
  for (const p of parts) {
    out.set(p, offset)
    offset += p.length
  }
  return out
}

function makeChunkNonce(noncePrefix: Uint8Array, chunkIndex: number, isFinal: boolean): Uint8Array {
  if (chunkIndex > 0xFFFFFFFF) {
    throw new Error('STREAM chunk counter exceeded 32-bit maximum')
  }
  const nonce = new Uint8Array(12)
  nonce.set(noncePrefix, 0)
  const view = new DataView(nonce.buffer)
  view.setUint32(7, chunkIndex, false)
  nonce[11] = isFinal ? 0x01 : 0x00
  return nonce
}

function encodeFrame(ciphertext: Uint8Array): Uint8Array {
  const frame = new Uint8Array(4 + ciphertext.length)
  new DataView(frame.buffer).setUint32(0, ciphertext.length, false)
  frame.set(ciphertext, 4)
  return frame
}

async function importStreamKey(key: Uint8Array | CryptoKey, usage: 'encrypt' | 'decrypt'): Promise<CryptoKey> {
  if (!(key instanceof Uint8Array)) {
    return key
  }
  if (key.length !== 32) {
    throw new Error('STREAM encryption requires a 32-byte (256-bit) AES-256-GCM key')
  }
  return await crypto.subtle.importKey('raw', key as BufferSource, { name: 'AES-GCM' }, false, [usage])
}

/**
 * Create a Web `TransformStream` that encrypts an arbitrary byte stream using
 * STREAM chunked `AES-256-GCM`.
 */
export function createEncryptTransform(
  key: Uint8Array | CryptoKey,
  options?: StreamEncryptOptions,
): TransformStream<Uint8Array, Uint8Array> {
  const chunkSize = options?.chunkSize ?? DEFAULT_CHUNK_SIZE
  if (!Number.isInteger(chunkSize) || chunkSize < MIN_CHUNK_SIZE || chunkSize > MAX_CHUNK_SIZE) {
    throw new RangeError(`chunkSize must be an integer between ${MIN_CHUNK_SIZE} and ${MAX_CHUNK_SIZE}`)
  }

  const extraAad = toBytes(options?.additionalData)
  const noncePrefix = crypto.getRandomValues(new Uint8Array(NONCE_PREFIX_LEN))
  const header = new Uint8Array(STREAM_HEADER_LEN)
  header.set(STREAM_MAGIC, 0)
  header[4] = STREAM_VERSION
  new DataView(header.buffer).setUint32(5, chunkSize, false)
  header.set(noncePrefix, 9)

  const aad = concatUint8(header, extraAad)
  let cryptoKeyPromise: Promise<CryptoKey> | null = null
  let headerEmitted = false
  let chunkIndex = 0
  let pending: Uint8Array = new Uint8Array(0)

  async function encryptOneChunk(plain: Uint8Array, isFinal: boolean): Promise<Uint8Array> {
    if (!cryptoKeyPromise) {
      cryptoKeyPromise = importStreamKey(key, 'encrypt')
    }
    const cryptoKey = await cryptoKeyPromise
    const nonce = makeChunkNonce(noncePrefix, chunkIndex++, isFinal)
    const ct = new Uint8Array(
      await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv: nonce as BufferSource, additionalData: aad as BufferSource },
        cryptoKey,
        plain as BufferSource,
      ),
    )
    return encodeFrame(ct)
  }

  return new TransformStream<Uint8Array, Uint8Array>({
    async transform(chunk, controller) {
      if (!headerEmitted) {
        controller.enqueue(header)
        headerEmitted = true
      }

      pending = concatUint8(pending, chunk)
      // Always keep at least 1 byte buffered (when possible) so flush() emits the true final chunk
      while (pending.length > chunkSize) {
        const slice = pending.subarray(0, chunkSize)
        pending = pending.subarray(chunkSize)
        controller.enqueue(await encryptOneChunk(slice, false))
      }
    },

    async flush(controller) {
      if (!headerEmitted) {
        controller.enqueue(header)
        headerEmitted = true
      }
      // Always emit a final authenticated chunk (even for empty input) so truncation is impossible
      controller.enqueue(await encryptOneChunk(pending, true))
      pending = new Uint8Array(0)
    },
  })
}

/**
 * Create a Web `TransformStream` that decrypts and authenticates a STREAM
 * chunked `AES-256-GCM` stream. Throws on tampering, reordering, or truncation.
 */
export function createDecryptTransform(
  key: Uint8Array | CryptoKey,
  options?: StreamDecryptOptions,
): TransformStream<Uint8Array, Uint8Array> {
  const extraAad = toBytes(options?.additionalData)
  let cryptoKeyPromise: Promise<CryptoKey> | null = null
  let headerParsed = false
  let chunkSize = 0
  let noncePrefix: Uint8Array = new Uint8Array(0)
  let aad: Uint8Array = new Uint8Array(0)
  let chunkIndex = 0
  let sawFinal = false
  let pending: Uint8Array = new Uint8Array(0)

  function parseHeader(): void {
    if (pending.length < STREAM_HEADER_LEN) {
      return
    }
    for (let i = 0; i < 4; i++) {
      if (pending[i] !== STREAM_MAGIC[i]) {
        throw new Error('Invalid STREAM header magic')
      }
    }
    if (pending[4] !== STREAM_VERSION) {
      throw new Error(`Unsupported STREAM version: ${pending[4]}`)
    }
    chunkSize = new DataView(pending.buffer, pending.byteOffset + 5, 4).getUint32(0, false)
    if (chunkSize < MIN_CHUNK_SIZE || chunkSize > MAX_CHUNK_SIZE) {
      throw new Error(`Invalid STREAM chunk size: ${chunkSize}`)
    }
    const header = pending.slice(0, STREAM_HEADER_LEN)
    noncePrefix = header.slice(9, STREAM_HEADER_LEN)
    aad = concatUint8(header, extraAad)
    pending = pending.subarray(STREAM_HEADER_LEN)
    headerParsed = true
  }

  async function decryptFrame(ct: Uint8Array, isFinal: boolean): Promise<Uint8Array> {
    if (!cryptoKeyPromise) {
      cryptoKeyPromise = importStreamKey(key, 'decrypt')
    }
    const cryptoKey = await cryptoKeyPromise
    const nonce = makeChunkNonce(noncePrefix, chunkIndex++, isFinal)
    const pt = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: nonce as BufferSource, additionalData: aad as BufferSource },
      cryptoKey,
      ct as BufferSource,
    )
    return new Uint8Array(pt)
  }

  return new TransformStream<Uint8Array, Uint8Array>({
    async transform(chunk, controller) {
      if (sawFinal) {
        throw new Error('Unexpected trailing bytes after final STREAM chunk')
      }
      pending = concatUint8(pending, chunk)
      if (!headerParsed) {
        parseHeader()
      }
      if (!headerParsed) {
        return
      }

      // Decrypt complete non-final frames whenever more bytes follow after the frame
      while (pending.length >= 4) {
        const frameLen = new DataView(pending.buffer, pending.byteOffset, 4).getUint32(0, false)
        if (frameLen < GCM_TAG_LEN || frameLen > chunkSize + GCM_TAG_LEN) {
          throw new Error(`Invalid STREAM frame length: ${frameLen}`)
        }
        // Only treat as non-final if we already have trailing bytes beyond this frame
        if (pending.length <= 4 + frameLen) {
          break
        }
        const ct = pending.subarray(4, 4 + frameLen)
        pending = pending.subarray(4 + frameLen)
        controller.enqueue(await decryptFrame(ct, false))
      }
    },

    async flush(controller) {
      if (!headerParsed) {
        throw new Error('Truncated STREAM: incomplete header')
      }
      if (pending.length < 4) {
        throw new Error('Truncated STREAM: missing final chunk')
      }
      const frameLen = new DataView(pending.buffer, pending.byteOffset, 4).getUint32(0, false)
      if (frameLen < GCM_TAG_LEN || frameLen > chunkSize + GCM_TAG_LEN) {
        throw new Error(`Invalid final STREAM frame length: ${frameLen}`)
      }
      if (pending.length !== 4 + frameLen) {
        throw new Error('Truncated or trailing data in final STREAM chunk')
      }
      const ct = pending.subarray(4, 4 + frameLen)
      pending = new Uint8Array(0)
      const pt = await decryptFrame(ct, true)
      sawFinal = true
      if (pt.length > 0) {
        controller.enqueue(pt)
      }
    },
  })
}

async function runTransform(input: Uint8Array, transform: TransformStream<Uint8Array, Uint8Array>): Promise<Uint8Array> {
  const writer = transform.writable.getWriter()
  const reader = transform.readable.getReader()
  const chunks: Uint8Array[] = []

  const readAll = (async () => {
    while (true) {
      const { value, done } = await reader.read()
      if (done) break
      if (value) chunks.push(value)
    }
  })()

  try {
    if (input.length > 0) {
      await writer.write(input)
    }
    await writer.close()
    await readAll
  }
  catch (err) {
    await readAll.catch(() => {})
    throw err
  }
  return concatUint8(...chunks)
}

/**
 * Encrypt a byte buffer using STREAM chunked `AES-256-GCM`.
 */
export async function encryptStream(
  data: Uint8Array,
  key: Uint8Array | CryptoKey,
  options?: StreamEncryptOptions,
): Promise<Uint8Array> {
  return await runTransform(data, createEncryptTransform(key, options))
}

/**
 * Decrypt a STREAM chunked `AES-256-GCM` buffer.
 */
export async function decryptStream(
  encrypted: Uint8Array,
  key: Uint8Array | CryptoKey,
  options?: StreamDecryptOptions,
): Promise<Uint8Array> {
  return await runTransform(encrypted, createDecryptTransform(key, options))
}
