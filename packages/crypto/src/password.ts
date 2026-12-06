/**
 * Password hashing and verification using Bun's native password API.
 *
 * Defaults to Argon2id (OWASP recommended, memory-hard, resistant to GPU/ASIC
 * cracking and free of bcrypt's 72-byte truncation limit).
 */

export interface HashPasswordOptions {
  /** Password hashing algorithm (default: 'argon2id'). */
  algorithm?: 'bcrypt' | 'argon2id' | 'argon2i' | 'argon2d'
  /** bcrypt work factor (4-31, default: 12). */
  cost?: number
  /** Argon2 memory cost in KiB (default: 65536 = 64 MiB). */
  memoryCost?: number
  /** Argon2 time cost / iterations (default: 3). */
  timeCost?: number
  /**
   * When using bcrypt, passwords longer than 72 UTF-8 bytes are silently
   * truncated by the algorithm. Set to true only if you explicitly accept
   * legacy truncation behavior; otherwise prefer `argon2id`.
   */
  allowBcryptTruncation?: boolean
}

const BCRYPT_MAX_BYTES = 72
const MIN_BCRYPT_COST = 4
const MAX_BCRYPT_COST = 31
const DEFAULT_BCRYPT_COST = 12
const MIN_ARGON2_MEMORY_COST = 8192

/**
 * Hash a password using the specified algorithm (defaults to Argon2id).
 */
export async function hashPassword(
  password: string,
  options?: HashPasswordOptions,
): Promise<string> {
  const algorithm = options?.algorithm || 'argon2id'

  if (algorithm === 'bcrypt') {
    const cost = options?.cost ?? DEFAULT_BCRYPT_COST
    if (!Number.isInteger(cost) || cost < MIN_BCRYPT_COST || cost > MAX_BCRYPT_COST) {
      throw new RangeError(`bcrypt cost must be an integer between ${MIN_BCRYPT_COST} and ${MAX_BCRYPT_COST}`)
    }
    if (!options?.allowBcryptTruncation && new TextEncoder().encode(password).length > BCRYPT_MAX_BYTES) {
      throw new Error(
        `Password exceeds bcrypt's ${BCRYPT_MAX_BYTES}-byte limit and would be silently truncated. `
        + 'Use argon2id (recommended) or set allowBcryptTruncation: true.',
      )
    }
    return await Bun.password.hash(password, {
      algorithm: 'bcrypt',
      cost,
    })
  }

  // Argon2 variants
  const memoryCost = options?.memoryCost ?? 65536 // 64 MiB
  const timeCost = options?.timeCost ?? 3
  if (!Number.isInteger(memoryCost) || memoryCost < MIN_ARGON2_MEMORY_COST) {
    throw new RangeError(`Argon2 memoryCost must be an integer >= ${MIN_ARGON2_MEMORY_COST} KiB`)
  }
  if (!Number.isInteger(timeCost) || timeCost < 1) {
    throw new RangeError('Argon2 timeCost must be an integer >= 1')
  }

  return await Bun.password.hash(password, {
    algorithm,
    memoryCost,
    timeCost,
  })
}

/**
 * Verify a password against an Argon2 or bcrypt hash.
 */
export async function verifyPassword(password: string, hash: string): Promise<boolean> {
  return await Bun.password.verify(password, hash)
}

let cachedDummyHash: string | null = null

/**
 * Verify a password while mitigating account-enumeration timing side channels:
 * if `hash` is `null`, `undefined`, or empty (e.g. unknown username), still
 * executes a real Argon2id verification against a dummy hash before returning `false`.
 */
export async function verifyPasswordSafe(
  password: string,
  hash: string | null | undefined,
): Promise<boolean> {
  if (!hash) {
    if (!cachedDummyHash) {
      cachedDummyHash = await hashPassword('ts-security-dummy-timing-guard', {
        algorithm: 'argon2id',
        memoryCost: 65536,
        timeCost: 3,
      })
    }
    await Bun.password.verify(password, cachedDummyHash)
    return false
  }
  return await Bun.password.verify(password, hash)
}

/**
 * Check whether an existing stored password hash should be rehashed on next login
 * (e.g. migrating legacy bcrypt hashes to Argon2id, or raising memory/time cost).
 */
export function needsRehash(hash: string, options?: HashPasswordOptions): boolean {
  const targetAlg = options?.algorithm ?? 'argon2id'

  if (targetAlg === 'bcrypt') {
    const targetCost = options?.cost ?? DEFAULT_BCRYPT_COST
    const match = /^\$2[aby]\$(\d{2})\$/.exec(hash)
    if (!match) {
      return true
    }
    const currentCost = Number.parseInt(match[1], 10)
    return Number.isNaN(currentCost) || currentCost < targetCost
  }

  const targetMem = options?.memoryCost ?? 65536
  const targetTime = options?.timeCost ?? 3
  const argonRe = new RegExp('^\\$(argon2id|argon2i|argon2d)\\$v=\\d+\\$m=(\\d+),t=(\\d+),p=\\d+\\$')
  const match = argonRe.exec(hash)
  if (!match) {
    return true
  }
  const [, alg, memStr, timeStr] = match
  if (alg !== targetAlg) {
    return true
  }
  const currentMem = Number.parseInt(memStr, 10)
  const currentTime = Number.parseInt(timeStr, 10)
  return currentMem < targetMem || currentTime < targetTime
}

/**
 * Hash using bcrypt specifically (default cost: 12).
 * Prefer `argon2id` for new applications.
 */
export async function bcrypt(
  password: string,
  cost: number = DEFAULT_BCRYPT_COST,
  options?: { allowBcryptTruncation?: boolean },
): Promise<string> {
  return await hashPassword(password, {
    algorithm: 'bcrypt',
    cost,
    allowBcryptTruncation: options?.allowBcryptTruncation,
  })
}

/**
 * Hash using Argon2id specifically (OWASP recommended).
 */
export async function argon2id(
  password: string,
  options?: { memoryCost?: number, timeCost?: number },
): Promise<string> {
  return await hashPassword(password, {
    algorithm: 'argon2id',
    ...options,
  })
}

/**
 * Hash using Argon2i specifically.
 */
export async function argon2i(
  password: string,
  options?: { memoryCost?: number, timeCost?: number },
): Promise<string> {
  return await hashPassword(password, {
    algorithm: 'argon2i',
    ...options,
  })
}

/**
 * Hash using Argon2d specifically.
 */
export async function argon2d(
  password: string,
  options?: { memoryCost?: number, timeCost?: number },
): Promise<string> {
  return await hashPassword(password, {
    algorithm: 'argon2d',
    ...options,
  })
}
