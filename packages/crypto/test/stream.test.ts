import { describe, expect, it } from 'bun:test'
import { constantTimeEqual, randomBytes } from '../src/key'
import {
  createDecryptTransform,
  createEncryptTransform,
  decryptStream,
  encryptStream,
} from '../src/stream'

describe('STREAM chunked AES-256-GCM encryption', () => {
  it('round-trips multi-chunk, exact-boundary, and empty payloads with AAD', async () => {
    const key = randomBytes(32)

    for (const size of [0, 17, 1024, 3500]) {
      const data = randomBytes(size)
      const enc = await encryptStream(data, key, { chunkSize: 1024, additionalData: 'file:backup.tar' })
      const dec = await decryptStream(enc, key, { additionalData: 'file:backup.tar' })
      expect(constantTimeEqual(data, dec)).toBe(true)
    }
  })

  it('works with Web ReadableStream.pipeThrough for incremental streaming', async () => {
    const key = randomBytes(32)
    const original = randomBytes(5000)

    const source = new ReadableStream<Uint8Array>({
      start(controller) {
        // Feed irregular 333-byte chunks
        for (let i = 0; i < original.length; i += 333) {
          controller.enqueue(original.subarray(i, Math.min(i + 333, original.length)))
        }
        controller.close()
      },
    })

    const roundTripped = source
      .pipeThrough(createEncryptTransform(key, { chunkSize: 1024 }))
      .pipeThrough(createDecryptTransform(key))

    const outChunks: Uint8Array[] = []
    for await (const chunk of roundTripped as unknown as AsyncIterable<Uint8Array>) {
      outChunks.push(chunk)
    }
    const merged = Buffer.concat(outChunks)
    expect(constantTimeEqual(original, new Uint8Array(merged))).toBe(true)
  })

  it('rejects chunk reordering, stream truncation, and wrong AAD', async () => {
    const key = randomBytes(32)
    const data = randomBytes(2500) // 3 chunks with chunkSize=1024
    const enc = await encryptStream(data, key, { chunkSize: 1024, additionalData: 'aad-1' })

    // Wrong AAD must fail
    await expect(decryptStream(enc, key, { additionalData: 'aad-2' })).rejects.toThrow()

    // Truncating the final chunk must fail (isFinal bit prevents silent truncation!)
    const chunk0Len = new DataView(enc.buffer, enc.byteOffset + 16, 4).getUint32(0, false)
    const truncatedAfterChunk0 = enc.slice(0, 16 + 4 + chunk0Len)
    await expect(decryptStream(truncatedAfterChunk0, key, { additionalData: 'aad-1' })).rejects.toThrow()

    // Swapping chunk 0 and chunk 1 must fail (counter in nonce prevents reordering!)
    const chunk0Start = 16
    const chunk0End = chunk0Start + 4 + chunk0Len
    const chunk1Len = new DataView(enc.buffer, enc.byteOffset + chunk0End, 4).getUint32(0, false)
    const chunk1End = chunk0End + 4 + chunk1Len
    const reordered = new Uint8Array(enc.length)
    reordered.set(enc.subarray(0, 16), 0)
    reordered.set(enc.subarray(chunk0End, chunk1End), 16)
    reordered.set(enc.subarray(chunk0Start, chunk0End), 16 + (chunk1End - chunk0End))
    reordered.set(enc.subarray(chunk1End), chunk1End)
    await expect(decryptStream(reordered, key, { additionalData: 'aad-1' })).rejects.toThrow()
  })
})
