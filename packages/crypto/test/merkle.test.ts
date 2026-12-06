import { describe, expect, it } from 'bun:test'
import { buildMerkleTree, getMerkleProof, verifyMerkleProof } from '../src/merkle'

describe('Post-Quantum Hash-Based Merkle Tree (RFC 6962 / RFC 9162)', () => {
  it('builds SHA-384 Merkle trees and verifies O(log N) inclusion proofs for every leaf across odd and even sizes', () => {
    for (const size of [1, 2, 3, 4, 5, 7, 8, 13]) {
      const entries = Array.from({ length: size }, (_, i) => `cert-leaf-${i}`)
      const tree = buildMerkleTree(entries, 'sha384')
      expect(tree.root.length).toBe(96) // 48-byte SHA-384 hex

      for (let i = 0; i < size; i++) {
        const proof = getMerkleProof(tree, i)
        expect(verifyMerkleProof(entries[i], proof, tree.root)).toBe(true)
        // Wrong entry must fail
        expect(verifyMerkleProof(`forged-leaf-${i}`, proof, tree.root)).toBe(false)
      }
    }
  })

  it('prevents CVE-2012-2459 trailing-leaf duplication forgery and rejects tampered proofs', () => {
    const t3 = buildMerkleTree(['a', 'b', 'c'], 'sha384')
    const t4 = buildMerkleTree(['a', 'b', 'c', 'c'], 'sha384')
    expect(t3.root).not.toBe(t4.root)

    const proof = getMerkleProof(t3, 1)
    const badProof = { ...proof, leafIndex: 2 }
    expect(verifyMerkleProof('b', badProof, t3.root)).toBe(false)
    expect(verifyMerkleProof('b', proof, '0'.repeat(96))).toBe(false)
  })
})
