import { describe, expect, it } from 'bun:test'
import { md5 } from '../src/md5'

describe('MD5 (RFC 1321 test vectors)', () => {
  it('matches official RFC 1321 Appendix A.5 test vectors', () => {
    const vectors: [string, string][] = [
      ['', 'd41d8cd98f00b204e9800998ecf8427e'],
      ['a', '0cc175b9c0f1b6a831c399e269772661'],
      ['abc', '900150983cd24fb0d6963f7d28e17f72'],
      ['message digest', 'f96b697d7cb7938d525a2f31aaf161d0'],
      ['abcdefghijklmnopqrstuvwxyz', 'c3fcd3d76192e4007dfb496cca67e13b'],
      ['ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789', 'd174ab98d277d9f5a5611c2c9f419d9f'],
      ['12345678901234567890123456789012345678901234567890123456789012345678901234567890', '57edf4a22be3c955ac49da2e2107b67a'],
    ]

    for (const [input, expected] of vectors) {
      expect(md5.create().update(input).digest().toHex()).toBe(expected)
    }
  })

  it('handles UTF-8 encoding consistently with native MD5', () => {
    const input = 'café naïve 🔐'
    const expected = new Bun.CryptoHasher('md5').update(input).digest('hex')
    expect(md5.create().update(input, 'utf8').digest().toHex()).toBe(expected)
  })
})
