/**
 * Post-Quantum Hash-Based Merkle Tree & Inclusion Proofs (RFC 6962 / RFC 9162).
 *
 * Implements the domain-separated binary Merkle Tree hash (MTH) construction
 * underlying Certificate Transparency and IETF Merkle Tree Certificates (MTCs):
 * - Leaf hash:     H(0x00 || leaf)
 * - Internal node: H(0x01 || left || right)
 * - Split rule:    largest power of two strictly less than n (immune to
 *                  duplicate-trailing-leaf second-preimage attacks / CVE-2012-2459)
 * - Defaults to `sha384` (CNSA 2.0 quantum-safe collision resistance).
 */

import { constantTimeEqual } from './key'

export type MerkleHashAlgorithm = 'sha384' | 'sha512' | 'sha256' | 'sha3-384'

export interface MerkleTree {
  algorithm: MerkleHashAlgorithm
  leafCount: number
  root: string
  leaves: Uint8Array[]
}

export interface MerkleInclusionProof {
  algorithm: MerkleHashAlgorithm
  leafIndex: number
  treeSize: number
  /** Audit path hashes from leaf up to root (hex-encoded). */
  auditPath: string[]
}

function toBytes(input: string | Uint8Array): Uint8Array {
  return typeof input === 'string' ? new TextEncoder().encode(input) : input
}

function hashLeaf(leaf: Uint8Array, algorithm: MerkleHashAlgorithm): Uint8Array {
  const hasher = new Bun.CryptoHasher(algorithm)
  hasher.update(new Uint8Array([0x00]))
  hasher.update(leaf)
  return new Uint8Array(hasher.digest())
}

function hashNode(left: Uint8Array, right: Uint8Array, algorithm: MerkleHashAlgorithm): Uint8Array {
  const hasher = new Bun.CryptoHasher(algorithm)
  hasher.update(new Uint8Array([0x01]))
  hasher.update(left)
  hasher.update(right)
  return new Uint8Array(hasher.digest())
}

function largestPowerOfTwoLessThan(n: number): number {
  let k = 1
  while ((k << 1) < n) {
    k <<= 1
  }
  return k
}

function mth(leafHashes: Uint8Array[], start: number, end: number, algorithm: MerkleHashAlgorithm): Uint8Array {
  const count = end - start
  if (count === 0) {
    return new Uint8Array(new Bun.CryptoHasher(algorithm).digest())
  }
  if (count === 1) {
    return leafHashes[start]
  }
  const k = largestPowerOfTwoLessThan(count)
  const left = mth(leafHashes, start, start + k, algorithm)
  const right = mth(leafHashes, start + k, end, algorithm)
  return hashNode(left, right, algorithm)
}

function buildAuditPath(
  leafHashes: Uint8Array[],
  index: number,
  start: number,
  end: number,
  algorithm: MerkleHashAlgorithm,
  out: Uint8Array[],
): void {
  const count = end - start
  if (count <= 1) {
    return
  }
  const k = largestPowerOfTwoLessThan(count)
  const relIdx = index - start
  if (relIdx < k) {
    buildAuditPath(leafHashes, index, start, start + k, algorithm, out)
    out.push(mth(leafHashes, start + k, end, algorithm))
  }
  else {
    buildAuditPath(leafHashes, index, start + k, end, algorithm, out)
    out.push(mth(leafHashes, start, start + k, algorithm))
  }
}

/**
 * Build an RFC 6962/9162 domain-separated Merkle Tree (default: `sha384`).
 */
export function buildMerkleTree(
  entries: Array<string | Uint8Array>,
  algorithm: MerkleHashAlgorithm = 'sha384',
): MerkleTree {
  const leafHashes = entries.map(e => hashLeaf(toBytes(e), algorithm))
  const rootBytes = mth(leafHashes, 0, leafHashes.length, algorithm)
  return {
    algorithm,
    leafCount: entries.length,
    root: Buffer.from(rootBytes).toString('hex'),
    leaves: leafHashes,
  }
}

/**
 * Generate a compact O(log N) Merkle inclusion proof for the entry at `leafIndex`.
 */
export function getMerkleProof(tree: MerkleTree, leafIndex: number): MerkleInclusionProof {
  if (!Number.isInteger(leafIndex) || leafIndex < 0 || leafIndex >= tree.leafCount) {
    throw new RangeError(`leafIndex (${leafIndex}) out of bounds for tree size ${tree.leafCount}`)
  }
  const path: Uint8Array[] = []
  buildAuditPath(tree.leaves, leafIndex, 0, tree.leafCount, tree.algorithm, path)
  return {
    algorithm: tree.algorithm,
    leafIndex,
    treeSize: tree.leafCount,
    auditPath: path.map(h => Buffer.from(h).toString('hex')),
  }
}

/**
 * Verify an RFC 9162 Merkle inclusion proof against a trusted root hash in constant time.
 */
export function verifyMerkleProof(
  entry: string | Uint8Array,
  proof: MerkleInclusionProof,
  expectedRootHex: string,
): boolean {
  if (
    !Number.isInteger(proof.leafIndex)
    || !Number.isInteger(proof.treeSize)
    || proof.leafIndex < 0
    || proof.leafIndex >= proof.treeSize
  ) {
    return false
  }

  let fn = proof.leafIndex
  let sn = proof.treeSize - 1
  let current = hashLeaf(toBytes(entry), proof.algorithm)

  for (const hexSibling of proof.auditPath) {
    if (sn === 0) {
      return false
    }
    if (!/^[0-9a-f]+$/i.test(hexSibling) || (hexSibling.length & 1) !== 0) {
      return false
    }
    const sibling = new Uint8Array(Buffer.from(hexSibling, 'hex'))

    if ((fn & 1) === 1 || fn === sn) {
      current = hashNode(sibling, current, proof.algorithm)
      while ((fn & 1) === 0 && fn !== 0) {
        fn >>>= 1
        sn >>>= 1
      }
    }
    else {
      current = hashNode(current, sibling, proof.algorithm)
    }

    fn >>>= 1
    sn >>>= 1
  }

  if (sn !== 0) {
    return false
  }

  const computedHex = Buffer.from(current).toString('hex')
  return constantTimeEqual(computedHex, expectedRootHex.toLowerCase())
}
