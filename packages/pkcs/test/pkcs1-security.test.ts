import { describe, expect, it } from 'bun:test'
import { sha256 } from '@stacksjs/ts-hash'
import { decode_rsa_oaep, encode_rsa_oaep, pkcs1 } from '../src/pkcs1'

function xorStr(a: string, b: string): string {
  let out = ''
  for (let i = 0; i < a.length; i++) {
    out += String.fromCharCode(a.charCodeAt(i) ^ b.charCodeAt(i))
  }
  return out
}

function buildCraftedOaepBlock(keyBytes: number, badDb: string): string {
  const md = sha256.create()
  const seed = 's'.repeat(md.digestLength)
  const dbMask = pkcs1.rsa_mgf1(seed, keyBytes - md.digestLength - 1, sha256.create())
  const maskedDB = xorStr(badDb, dbMask)
  const seedMask = pkcs1.rsa_mgf1(maskedDB, md.digestLength, sha256.create())
  const maskedSeed = xorStr(seed, seedMask)
  return `\x00${maskedSeed}${maskedDB}`
}

describe('PKCS#1 RSAES-OAEP constant-time padding validation', () => {
  const fakeKey = { n: { bitLength: () => 2048 } }
  const keyBytes = 256

  it('round-trips valid OAEP-SHA256 messages including empty and leading-zero payloads', () => {
    for (const msg of ['', 'hello', '\x00\x01\x02\x00secret']) {
      const em = encode_rsa_oaep(fakeKey, msg, { md: sha256.create() })
      expect(decode_rsa_oaep(fakeKey, em, { md: sha256.create() })).toBe(msg)
    }
  })

  it('rejects non-zero even bytes (0x02, 0x04, 0xFE) in PS padding string', () => {
    const md = sha256.create()
    md.update('', 'raw')
    const lHash = md.digest().getBytes()
    const msg = 'payload'
    const psLen = keyBytes - 2 * md.digestLength - 2 - msg.length

    for (const badByte of [0x02, 0x04, 0x80, 0xFE]) {
      const badPs = String.fromCharCode(badByte) + '\x00'.repeat(psLen - 1)
      const badDb = `${lHash}${badPs}\x01${msg}`
      const em = buildCraftedOaepBlock(keyBytes, badDb)
      expect(() => decode_rsa_oaep(fakeKey, em, { md: sha256.create() })).toThrow(
        'Invalid RSAES-OAEP padding.',
      )
    }
  })

  it('rejects DB with no 0x01 separator byte', () => {
    const md = sha256.create()
    md.update('', 'raw')
    const lHash = md.digest().getBytes()
    const dbLen = keyBytes - md.digestLength - 1
    const badDb = lHash + '\x00'.repeat(dbLen - md.digestLength)
    const em = buildCraftedOaepBlock(keyBytes, badDb)
    expect(() => decode_rsa_oaep(fakeKey, em, { md: sha256.create() })).toThrow(
      'Invalid RSAES-OAEP padding.',
    )
  })
})
