<p align="center"><img src=".github/art/cover.jpg" alt="Social Card of this repo"></p>

[![npm version][npm-version-src]][npm-version-href]
[![GitHub Actions][github-actions-src]][github-actions-href]
[![Commitizen friendly](https://img.shields.io/badge/commitizen-friendly-brightgreen.svg)](http://commitizen.github.io/cz-cli/)
<!-- [![npm downloads][npm-downloads-src]][npm-downloads-href] -->
<!-- [![Codecov][codecov-src]][codecov-href] -->

# ts-security

> A comprehensive TypeScript security library providing cryptographic primitives and utilities with a focus on type safety, security, performance, and modern best practices.

## Features

- ⚛️ **Post-Quantum Cryptography (NIST FIPS 203 & 204)**
  - `ML-KEM-768` and `ML-KEM-1024` key encapsulation _(FIPS 203)_
  - Single- and multi-recipient hybrid `X25519MLKEM768` / `X25519MLKEM1024` authenticated encryption (`hybridEncrypt`, `hybridEncryptMulti`)
  - `ML-DSA-44`, `ML-DSA-65`, and `ML-DSA-87` digital signatures _(FIPS 204)_
  - Algorithm-pinned post-quantum signed tokens (`signToken` / `verifyToken` supporting `ML-DSA`, `ES384`, `EdDSA`, and hybrid dual signatures)
  - NSA interim guidance `ECDSA P-384` + `SHA-384` and hybrid dual signatures (`ECDSA-P384 + ML-DSA`)
  - Native X.509 v3 certificate, CA-signed chain & PKCS#10 CSR generation and verification (`createSelfSignedCertificate`, `issueCertificate`, `verifyCertificateChain`, `createCsr`, `verifyCsrSignature`) for `ECDSA-P384`, `ML-DSA-65`, `ML-DSA-87`, and `Ed25519`
  - Hybrid PQC key bundle serialization (`exportHybridKemPrivateKey` / `importHybridKemPrivateKey`, `exportHybridSignPrivateKey`) and passphrase-encrypted PEM/JSON secret storage (`encryptPrivateKeyPem`, `encryptJsonSecret`)
  - RFC 9162 domain-separated `SHA-384` Merkle trees & inclusion proofs (`buildMerkleTree`, `getMerkleProof`, `verifyMerkleProof`) and unconditionally quantum-safe Shamir Secret Sharing over GF(2^8) (`splitSecret`, `combineShares`)
  - X.509 certificate & SPKI quantum-readiness inspection (`inspectCertificate`, `inspectPublicKeyPem`, `assessQuantumReadiness`)
  - Full NIST PQC OID registry (`ML-KEM`, `ML-DSA`, `SLH-DSA`, `secp384r1`, `X25519`, `AES-GCM`, `SHA-3`)

- 🔒 **Cryptographic Primitives, Streaming & App Security**
  - Authenticated `AES-256-GCM` encryption with AAD, versioned crypto-agile envelopes (`encryptEnvelope` / `decryptEnvelope`), STREAM chunked encryption (`encryptStream` / `createEncryptTransform`), `HKDF-SHA-384`, and OWASP PBKDF2 defaults (600,000 iterations)
  - RFC 3394 `AES-256-KW` & `AES-256-GCM` key wrapping (`wrapKey` / `unwrapKey`), secret zeroization (`wipeBytes`), and high-entropy passphrase utilities
  - Authenticated encrypted session sealing with key rotation (`sealSession` / `unsealSession`), RFC 6265bis hardened cookie serialization (`serializeSecureCookie`), structured prefixed API keys with CRC-32 checksums (`generateApiKey`, `isValidApiKeyFormat`, `verifyApiKey`), and log secret redaction (`redactSecret`)
  - RFC 6238 TOTP / RFC 4226 HOTP (with `otpauth://` URIs), replay-protected HMAC-SHA256 webhooks (`signWebhook` / `verifyWebhook`), CSRF protection, and OWASP HTTP security headers + CSP Level 3 nonces (`createSecurityHeaders`, `generateCspNonce`)
  - SHA-2 _(SHA-256, SHA-384, SHA-512)_, SHA-3 _(SHA3-256/384/512)_, BLAKE2b, and constant-time HMAC verification
  - Argon2id default password hashing with `needsRehash()` upgrade detection and timing-safe `verifyPasswordSafe()` (plus bcrypt support), native `Ed25519` / `X25519`, and legacy RSA _(deprecated for new systems; see Post-Quantum Migration Guide)_

- 🛡️ **Secure Random Number Generation**
  - Fortuna CSPRNG implementation
  - Multiple entropy sources
  - Automatic reseeding
  - Browser and Bun / Node.js support

- 📜 **Certificate Management**
  - X.509 certificate handling
  - PEM encoding/decoding
  - Certificate signing request _(CSR)_ creation
  - Certificate chain validation

- 🔐 **TLS/SSL Support**
  - TLS protocol implementation
  - Secure socket connections
  - Certificate-based authentication
  - Modern cipher suite support

- 🎯 **Type Safety**
  - Full TypeScript support
  - Comprehensive type definitions
  - Strict type checking
  - Modern ES6+ features

- 🧰 **Utilities**
  - Base-N encoding _(Base64, Base58, etc.)_
  - ASN.1 encoding/decoding
  - BigInteger arithmetic
  - Buffer manipulation

## Install

```bash
# bun
bun install ts-security

# npm
npm install ts-security

# pnpm
pnpm install ts-security
```

## Get Started

After installing the package, you can import and use post-quantum and classical cryptographic functions:

```ts
import {
  assessQuantumReadiness,
  encrypt,
  decrypt,
  generateHybridKemKeyPair,
  generateMlDsaKeyPair,
  generateP384KeyPair,
  hybridDecrypt,
  hybridEncrypt,
  mlDsaSign,
  mlDsaVerify,
  p384Sign,
  p384Verify,
  sha384,
} from 'ts-security'

// Post-Quantum Hybrid Public-Key Encryption (replaces RSA)
const kemKeys = await generateHybridKemKeyPair('ML-KEM-768')
const envelope = await hybridEncrypt('Confidential message', kemKeys.publicKey)
const plain = new TextDecoder().decode(await hybridDecrypt(envelope, kemKeys.privateKey))

// Post-Quantum Digital Signatures (FIPS 204 ML-DSA)
const sigKeys = await generateMlDsaKeyPair('ML-DSA-65')
const signature = await mlDsaSign('Release artifact', sigKeys.privateKey)
const valid = await mlDsaVerify('Release artifact', signature, sigKeys.publicKey)

// Interim NSA Guidance Signatures (ECDSA P-384 + SHA-384)
const p384Keys = await generateP384KeyPair()
const p384Sig = await p384Sign('TLS / interim payload', p384Keys.privateKey)
const p384Ok = await p384Verify('TLS / interim payload', p384Sig, p384Keys.publicKey)

// Authenticated AES-256-GCM (passphrase-based, 600k PBKDF2 iterations)
const { encrypted } = await encrypt('Hello, World!', 'strong-passphrase')
const decrypted = await decrypt(encrypted, 'strong-passphrase')

// SHA-384 Hashing (CNSA 2.0)
const digest = sha384('Hello, World!')

// Audit your stack's post-quantum readiness (0-100)
const report = assessQuantumReadiness({
  tlsKeyExchange: 'X25519MLKEM768',
  certificateKeyType: 'P-384',
  symmetricCipher: 'AES-256-GCM',
  hashAlgorithm: 'SHA-384',
})
```

> **Migrating off RSA?** RSA-2048/4096 is vulnerable to Shor's algorithm and Harvest-Now, Decrypt-Later attacks. Read our [Post-Quantum Cryptography Migration Guide](./docs/guide/post-quantum-migration.md) for step-by-step code, certificate (ECDSA P-384), and TLS (`X25519MLKEM768`) migration instructions.

For more detailed examples and API documentation, please visit our [documentation](https://ts-security.stacksjs.org).

## Testing

```bash
bun test
```

## Changelog

Please see our [releases](https://github.com/stacksjs/ts-security/releases) page for more information on what has changed recently.

## Contributing

Please review the [Contributing Guide](https://github.com/stacksjs/contributing) for details.

## Community

For help, discussion about best practices, or any other conversation that would benefit from being searchable:

[Discussions on GitHub](https://github.com/stacksjs/stacks/discussions)

For casual chit-chat with others using this package:

[Join the Stacks Discord Server](https://stacksjs.com/discord)

## Postcardware

“Software that is free, but hopes for a postcard.” We love receiving postcards from around the world showing where `ts-security` is being used! We showcase them on our website too.

Our address: Stacks.js, 12665 Village Ln #2306, Playa Vista, CA 90094, United States 🌎

## Sponsors

We would like to extend our thanks to the following sponsors for funding Stacks development. If you are interested in becoming a sponsor, please reach out to us.

- [JetBrains](https://www.jetbrains.com/)
- [The Solana Foundation](https://solana.com/)

## Credits

- [Dave Longley](https://github.com/dlongley)
- [node-forge](https://github.com/digitalbazaar/forge)
- [Chris Breuer](https://github.com/chrisbbreuer)
- [All Contributors](../../contributors)

## License

The MIT License (MIT). Please see [LICENSE](https://github.com/stacksjs/stacks/tree/main/LICENSE.md) for more information.

Made with 💙

<!-- Badges -->
[npm-version-src]: https://img.shields.io/npm/v/@stacksjs/ts-security?style=flat-square
[npm-version-href]: https://npmjs.com/package/@stacksjs/ts-security
[github-actions-src]: https://img.shields.io/github/actions/workflow/status/stacksjs/ts-security/ci.yml?style=flat-square&branch=main
[github-actions-href]: https://github.com/stacksjs/ts-security/actions?query=workflow%3Aci

<!-- [codecov-src]: https://img.shields.io/codecov/c/gh/stacksjs/ts-security/main?style=flat-square
[codecov-href]: https://codecov.io/gh/stacksjs/ts-security -->
