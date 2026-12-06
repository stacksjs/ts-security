export * from '../packages/utils/src'
export * from '../packages/aes/src'
export * from '../packages/base-x/src'
export * from '../packages/pem/src'
export * from '../packages/pki/src'
export * from '../packages/asn1/src'
export * from '../packages/jsbn/src'
export * from '../packages/pkcs/src'
export * from '../packages/prime/src'
export * from '../packages/crypto/src'
export * from '../packages/oids'

// Explicit disambiguated re-exports for packages that share symbol names with `packages/crypto`
// (avoids ESM `export *` ambiguity which would otherwise resolve collided names to `undefined`).
export {
  decrypt as rsaDecrypt,
  encrypt as rsaEncrypt,
  rsa,
  generateKeyPair as generateRsaKeyPair,
  privateKeyFromAsn1,
  privateKeyToAsn1,
  publicKeyFromAsn1,
  publicKeyToAsn1,
  publicKeyToRSAPublicKey,
  publicKeyToSubjectPublicKeyInfo,
  setPrivateKey,
  setRsaPrivateKey,
  setRsaPublicKey,
  wrapRsaPrivateKey,
  privateKeyFromJwk,
  publicKeyFromJwk,
  addRSAKeyOps,
  createKeyPairGenerationState,
  stepKeyPairGenerationState,
  detectNodeCrypto,
  detectSubtleCrypto,
  detectSubtleMsCrypto,
  rsaPublicKeyValidator,
} from '../packages/rsa/src'
export type { RSA, RSAKey, RSAKeyWithOps } from '../packages/rsa/src'

// Streaming pure-TS MessageDigest factories (e.g. for legacy PKCS#1 / X.509 signing)
export {
  createSHA384,
  md5 as md5Digest,
  sha1 as sha1Digest,
  sha256 as sha256Digest,
  sha384 as sha384Digest,
  sha512 as sha512Digest,
} from '../packages/hash/src'

// Explicitly resolve primary modern crypto functions so ESM consumers always receive them cleanly
export type { DEKInfo, PEMEncodeOptions, PEMHeader, PEMMessage, ProcType } from '../packages/pem/src'

export {
  decrypt,
  encrypt,
  sha1,
  sha256,
  sha384,
  sha512,
} from '../packages/crypto/src'
