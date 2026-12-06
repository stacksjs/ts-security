import { describe, expect, it } from 'bun:test'
import { constantTimeEqual, randomBytes } from '../src/key'
import { combineShares, splitSecret } from '../src/shamir'

describe('Shamir Secret Sharing over GF(2^8)', () => {
  it('splits a 32-byte master key into 3-of-5 shares and reconstructs from any 3 shares', () => {
    const masterKey = randomBytes(32)
    const shares = splitSecret(masterKey, { shares: 5, threshold: 3 })
    expect(shares).toHaveLength(5)

    // Any 3 shares reconstruct the exact master key
    expect(constantTimeEqual(combineShares([shares[0], shares[2], shares[4]]), masterKey)).toBe(true)
    expect(constantTimeEqual(combineShares([shares[1], shares[3], shares[4]]), masterKey)).toBe(true)
    expect(constantTimeEqual(combineShares(shares), masterKey)).toBe(true)
  })

  it('rejects insufficient shares, duplicate shares, and tampered shares', () => {
    const shares = splitSecret('post-quantum root key material', { shares: 4, threshold: 3 })

    expect(() => combineShares([shares[0], shares[1]])).toThrow(/Insufficient/)
    expect(() => combineShares([shares[0], shares[0], shares[1]])).toThrow(/Duplicate/)

    // Tamper a character in one share payload
    const parts = shares[2].split(':')
    parts[3] = (parts[3][0] === 'A' ? 'B' : 'A') + parts[3].slice(1)
    const tampered = parts.join(':')

    expect(() => combineShares([shares[0], shares[1], tampered])).toThrow(/integrity/)
  })

  it('supports unauthenticated raw mode and validates threshold bounds', () => {
    const shares = splitSecret('raw-mode', { shares: 3, threshold: 2, authenticated: false })
    expect(new TextDecoder().decode(combineShares([shares[1], shares[2]]))).toBe('raw-mode')

    expect(() => splitSecret('x', { shares: 1, threshold: 1 })).toThrow(RangeError)
    expect(() => splitSecret('x', { shares: 3, threshold: 4 })).toThrow(RangeError)
    expect(() => splitSecret('', { shares: 3, threshold: 2 })).toThrow()
  })
})
