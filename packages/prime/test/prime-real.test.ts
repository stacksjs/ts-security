import { describe, expect, it } from 'bun:test'
import { generateProbablePrime } from '../src'

function genPrime(bits: number): Promise<any> {
  return new Promise((resolve, reject) => {
    generateProbablePrime(bits, {}, (err, num) => {
      if (err) reject(err)
      else resolve(num)
    })
  })
}

describe('Real prime generation (packages/prime)', () => {
  it('generates exact bit-length probable primes across small and cryptographic sizes', async () => {
    for (const bits of [4, 8, 16, 32, 64, 128]) {
      const p = await genPrime(bits)
      expect(p.bitLength()).toBe(bits)
      expect(p.isProbablePrime(20)).toBe(true)
    }
  })

  it('rejects invalid bit lengths (< 2 or non-integer)', async () => {
    await expect(genPrime(0)).rejects.toThrow(RangeError)
    await expect(genPrime(1)).rejects.toThrow(RangeError)
    await expect(genPrime(-8)).rejects.toThrow(RangeError)
    await expect(genPrime(16.5)).rejects.toThrow(RangeError)
  })
})
