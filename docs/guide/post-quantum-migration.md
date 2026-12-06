---
title: Post-Quantum Cryptography Migration Guide
description: Practical instructions for migrating off RSA and classical ECC to ML-KEM, ML-DSA, X25519MLKEM768, and ECDSA P-384 with ts-security
---

# Post-Quantum Cryptography Migration Guide

RSA (including RSA-2048 and RSA-4096) and classical elliptic-curve cryptography (P-256, X25519, Ed25519) rely on integer factorization and discrete logarithms — problems solved in polynomial time by **Shor's algorithm** on a cryptographically relevant quantum computer (CRQC).

Even before large-scale fault-tolerant quantum computers exist, encrypted traffic and long-lived secrets are exposed **today** to **Harvest-Now, Decrypt-Later (HNDL)** attacks: adversaries capture classical TLS sessions or RSA-encrypted payloads now and decrypt them retroactively once quantum hardware matures.

## Regulatory & Industry Timelines

| Standard / Body | Guidance |
| --- | --- |
| **NIST FIPS 203 / 204 / 205 (2024)** | Standardized **ML-KEM** (key encapsulation), **ML-DSA** (lattice signatures), and **SLH-DSA** (stateless hash-based signatures). |
| **NIST IR 8547 (Transition Plan)** | Deprecates 112-bit classical algorithms (including **RSA-2048**) after **2030** and disallows them after **2035**. |
| **NSA CNSA 2.0** | Mandates **ML-KEM-1024**, **ML-DSA-87**, **AES-256**, and **SHA-384/SHA-512** (with **ECDSA P-384** as interim guidance for classical PKI). |
| **Open Web / Browsers & CDNs (2026–2027)** | Hybrid `X25519MLKEM768` TLS 1.3 key exchange + **ECDSA P-384** (`secp384r1`) certificates is the strongest deployable open-web setup today (**96/100** on `ismywebsitepostquantum.com`). Native post-quantum certificates (such as **Merkle Tree Certificates** and **ML-DSA X.509**) are targeted by browsers and CAs for **2027** (the final 4 points). |

## Algorithm Migration Matrix

| Use Case | Legacy / Avoid | Interim / Hybrid (Deploy Today) | Target Pure PQC |
| --- | --- | --- | --- |
| **TLS 1.3 Traffic Encryption (KEX)** | RSA KEX, `X25519`, `P-256` | `X25519MLKEM768` (IETF TLS 1.3) | `ML-KEM-768` / `ML-KEM-1024` |
| **Public Web TLS Certificates** | `RSA-2048`, `P-256` | `ECDSA P-384` + `SHA-384` (NSA interim) | Merkle Tree Certificates / `ML-DSA` (2027+) |
| **Public-Key Data Encryption** | `RSA-OAEP`, `RSAES-PKCS1-v1_5` | `hybridEncrypt` (`X25519MLKEM768` + `AES-256-GCM`) | `ML-KEM-768` / `ML-KEM-1024` + `AES-256-GCM` |
| **App / API / Artifact Signing** | `RSA-2048`, `RSASSA-PKCS1-v1_5` | `hybridSign` (`ECDSA-P384 + ML-DSA-65`) | `ML-DSA-65` / `ML-DSA-87` (CNSA 2.0) |
| **Symmetric Encryption** | `AES-128-*`, `AES-CBC`, `3DES` | `AES-256-GCM` (~128-bit PQ security vs Grover) | `AES-256-GCM` |
| **Hashing & KDF** | `MD5`, `SHA-1`, `PBKDF2-100k` | `SHA-384`, `SHA-512`, `SHA3-384`, `HKDF-SHA-384`, `Argon2id` | `SHA-384`, `SHA-512`, `SHA3-384` |

## Migrating Application Code in `ts-security`

### 1. Replace RSA Encryption with Hybrid Post-Quantum Encryption (`X25519MLKEM768` + `AES-256-GCM`)

Before (vulnerable to Harvest-Now, Decrypt-Later):

```typescript
import { rsa, sha256 } from 'ts-security'

// Legacy RSA-2048 — vulnerable to Shor's algorithm
const ciphertext = rsaPublicKey.encrypt(secret, 'RSA-OAEP', { md: sha256.create() })
const plaintext = rsaPrivateKey.decrypt(ciphertext, 'RSA-OAEP', { md: sha256.create() })
```

After (quantum-safe hybrid `X25519MLKEM768` + `HKDF-SHA-384` + `AES-256-GCM`):

```typescript
import {
  generateHybridKemKeyPair,
  hybridDecrypt,
  hybridEncrypt,
} from 'ts-security'

// Generate a hybrid X25519 + ML-KEM-768 key pair (or pass 'ML-KEM-1024' for CNSA 2.0)
const recipient = await generateHybridKemKeyPair('ML-KEM-768')

// Encrypt arbitrary-length data with authenticated metadata (AAD)
const envelope = await hybridEncrypt('Confidential payload', recipient.publicKey, {
  additionalData: 'tenant:acme|v1',
})

// Decrypt and verify authenticity
const decryptedBytes = await hybridDecrypt(envelope, recipient.privateKey, {
  additionalData: 'tenant:acme|v1',
})
const plaintext = new TextDecoder().decode(decryptedBytes)
```

For direct FIPS 203 key encapsulation without the classical hybrid component (e.g. CNSA 2.0 internal services):

```typescript
import {
  generateMlKemKeyPair,
  mlKemDecapsulate,
  mlKemEncapsulate,
} from 'ts-security'

const kp = await generateMlKemKeyPair('ML-KEM-1024')
const { ciphertext, sharedSecret } = await mlKemEncapsulate(kp.publicKey, 'ML-KEM-1024')
const recoveredSecret = await mlKemDecapsulate(kp.privateKey, ciphertext, 'ML-KEM-1024')
```

### 2. Replace RSA Signatures with ML-DSA or Hybrid `P-384 + ML-DSA`

For internal services, tokens, webhooks, and software/artifact signing, adopt **ML-DSA-65** (NIST Level 3) or **ML-DSA-87** (NIST Level 5 / CNSA 2.0) directly:

```typescript
import {
  exportPrivateKeyPem,
  exportPublicKeyPem,
  generateMlDsaKeyPair,
  importPublicKeyPem,
  mlDsaSign,
  mlDsaVerify,
} from 'ts-security'

const kp = await generateMlDsaKeyPair('ML-DSA-65') // or 'ML-DSA-87'
const signature = await mlDsaSign('release-v2.0.0-sha384:...', kp.privateKey)

// Standard SPKI / PKCS#8 PEM export & import
const pubPem = await exportPublicKeyPem(kp.publicKey)
const privPem = await exportPrivateKeyPem(kp.privateKey)
const importedPub = await importPublicKeyPem(pubPem, 'ML-DSA-65')

const isValid = await mlDsaVerify('release-v2.0.0-sha384:...', signature, importedPub)
```

When you need dual assurance during transition (valid only if **both** classical ECDSA P-384 and post-quantum ML-DSA verify):

```typescript
import {
  generateHybridSignKeyPair,
  hybridSign,
  hybridVerify,
} from 'ts-security'

const signer = await generateHybridSignKeyPair('ML-DSA-65')
const sig = await hybridSign('dual-signed manifest', signer.privateKey)
const ok = await hybridVerify('dual-signed manifest', sig, signer.publicKey)
```

For interim classical compatibility aligned with NSA Cyber P-384 guidance:

```typescript
import { generateP384KeyPair, p384Sign, p384Verify } from 'ts-security'

const kp = await generateP384KeyPair()
const sig = await p384Sign('interim P-384 payload', kp.privateKey)
const ok = await p384Verify('interim P-384 payload', sig, kp.publicKey)
```

### 3. Upgrade Symmetric Encryption, Hashing, and Passwords

- **Symmetric encryption**: Always use **AES-256-GCM** (256-bit keys give ~128-bit security against Grover's algorithm; AES-128 drops to ~64-bit). Use `encrypt()` / `decrypt()` (now defaulting to 600,000 PBKDF2-HMAC-SHA256 iterations and supporting AAD) or `encryptWithKey()` / `decryptWithKey()` with `hkdf()` (`SHA-384`).
- **Hashing & HMAC**: Prefer `sha384`, `sha512`, `sha3_384`, or `sha3_512`, and verify MACs with `verifyHmac()` (constant-time).
- **Passwords**: Use `hashPassword()` (now defaults to **Argon2id**, 64 MiB memory cost, no 72-byte bcrypt truncation).

### 4. Replace RS256/ES256 JWTs with Algorithm-Pinned Post-Quantum Signed Tokens

```typescript
import {
  generateMlDsaKeyPair,
  signToken,
  verifyToken,
} from 'ts-security'

const kp = await generateMlDsaKeyPair('ML-DSA-65') // or 'ML-DSA-87' / generateHybridSignKeyPair()
const token = await signToken({ role: 'admin' }, kp.privateKey, {
  algorithm: 'ML-DSA-65',
  kid: 'auth-2026-01',
  issuer: 'https://auth.example.com',
  audience: 'api.example.com',
  expiresIn: 900,
})

// Strict algorithm pinning blocks alg: "none" and downgrade attacks
const verified = await verifyToken(token, kp.publicKey, {
  algorithms: ['ML-DSA-65'],
  issuer: 'https://auth.example.com',
  audience: 'api.example.com',
})
```

### 5. Audit Existing PEM Certificates & Public Keys Automatically

Use `inspectCertificate()` and `inspectPublicKeyPem()` to scan your live X.509 certificates and SPKI keys for RSA-2048, P-256, NSA-interim P-384, or native ML-DSA/ML-KEM readiness, plus `assessQuantumReadiness()` to gate your deployment config in CI:

```typescript
import {
  assessQuantumReadiness,
  inspectCertificate,
  PQC_RECOMMENDATIONS,
} from 'ts-security'

// Inspect an actual PEM X.509 certificate
const certAudit = await inspectCertificate(certPem)
console.log(certAudit.publicKey.keyType, certAudit.quantumRisk, certAudit.daysRemaining)
// e.g. 'P-384' 'nsa-interim-p384' 88

// Score full TLS + crypto stack in CI
const report = assessQuantumReadiness({
  tlsKeyExchange: PQC_RECOMMENDATIONS.tlsKeyExchange, // 'X25519MLKEM768'
  certificateKeyType: PQC_RECOMMENDATIONS.interimTlsCertificateCurve, // 'P-384'
  symmetricCipher: PQC_RECOMMENDATIONS.symmetricCipher, // 'AES-256-GCM'
  hashAlgorithm: PQC_RECOMMENDATIONS.hash, // 'SHA-384'
})

console.log(report.score, report.status)
// 96 'post-quantum-ready-interim'
```

### 6. Use Crypto-Agile Envelopes, Multi-Recipient PQC, STREAM & Key Wrapping

- Prefer `encryptEnvelope()` / `decryptEnvelope()` (self-describing v2 `AES-256-GCM` envelopes that bind KDF iterations and key IDs into the GCM auth tag) so future iteration or KDF upgrades remain seamlessly decryptable.
- For group encryption, backups, or key-rotation overlap, use `hybridEncryptMulti()` / `hybridDecryptMulti()` to encrypt the payload once with `AES-256-GCM` and wrap the DEK for multiple `X25519MLKEM768` / `X25519MLKEM1024` recipients via RFC 3394 `AES-256-KW`.
- For large files and streams, use `encryptStream()` / `decryptStream()` (or `createEncryptTransform()` / `createDecryptTransform()`), implementing the STREAM chunked `AES-256-GCM` construction with per-chunk sequence nonces and final-chunk authentication against reordering or truncation.
- Use `wrapKey()` / `unwrapKey()` (RFC 3394 `AES-256-KW`) or `wrapKeyGcm()` / `unwrapKeyGcm()` for KMS-style DEK/KEK rotation, `encryptPrivateKeyPem()` / `encryptJsonSecret()` for passphrase-protected key storage at rest, `splitSecret()` / `combineShares()` (constant-time Shamir Secret Sharing over GF(2^8)) for unconditionally quantum-safe threshold key recovery, and `wipeBytes()` to zero sensitive key buffers after use.
- Generate and verify NSA-interim `ECDSA-P384` or native post-quantum `ML-DSA-65` / `ML-DSA-87` X.509 v3 self-signed certificates, CA-issued chains, and PKCS#10 CSRs directly in TypeScript via `createSelfSignedCertificate()`, `issueCertificate()`, `verifyCertificateChain()`, `createCsr()`, and `verifyCsrSignature()`.
- Build and verify RFC 9162 domain-separated `SHA-384` Merkle trees & inclusion proofs via `buildMerkleTree()`, `getMerkleProof()`, and `verifyMerkleProof()` (hash-based post-quantum transparency foundation behind Merkle Tree Certificates).

## Migrating Web & TLS Infrastructure Today (96/100 -> 100/100)

### Step 1: Enable `X25519MLKEM768` TLS 1.3 Key Exchange (Highest Priority — Stops HNDL)

- **Nginx (with OpenSSL 3.5+ / BoringSSL):**

```nginx
ssl_protocols TLSv1.3;
ssl_ecdh_curve X25519MLKEM768:X25519:secp384r1;
ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256;
```

- **Cloudflare / Vercel / Managed CDNs:** Ensure TLS 1.3 and post-quantum origin/edge key agreement (`X25519MLKEM768`) are enabled, and opt in to **ECDSA P-384** edge certificates where supported.
- **Verify your live domain:** Run `openssl s_client -connect example.com:443 -groups X25519MLKEM768` and check `Server Temp Key: X25519MLKEM768`, or scan your domain with `ismywebsitepostquantum.com`.

### Step 2: Upgrade TLS Certificates from RSA-2048 / P-256 to ECDSA P-384

- **Certbot / Let's Encrypt:**

```bash
certbot certonly --key-type ecdsa --elliptic-curve secp384r1 -d example.com
```

- **OpenSSL P-384 Key & CSR Generation:**

```bash
openssl ecparam -name secp384r1 -genkey -noout -out server-p384.key
openssl req -new -sha384 -key server-p384.key -out server-p384.csr
```

### Step 3: Prepare for Native Post-Quantum Certificates (2027+)

- Keep private-key and certificate issuance automated via ACME with short lifetimes (47–90 days) so your fleet is **crypto-agile**.
- Track IETF **Merkle Tree Certificates (MTCs)** and **ML-DSA X.509** profiles as public CAs and browsers roll out native PQ certificate verification.
- Ensure TLS proxies, load balancers, and client HTTP stacks tolerate larger post-quantum ClientHello/handshake packets without MTU/fragmentation drops.

## Phased Rollout Checklist

1. **Inventory cryptography:** Locate every RSA key, classical ECDH exchange, AES-128 cipher, SHA-1/MD5 digest, and long-lived encrypted archive.
2. **Stop Harvest-Now, Decrypt-Later first:** Enable `X25519MLKEM768` on all TLS 1.3 endpoints and migrate data-at-rest envelopes from RSA to `hybridEncrypt` (`X25519MLKEM768` + `AES-256-GCM`).
3. **Upgrade symmetric & hash primitives:** Move to `AES-256-GCM`, `SHA-384`/`SHA-512`/`SHA3-384`, `HKDF-SHA-384`, and `Argon2id`.
4. **Upgrade certificates & signatures:** Roll public TLS certificates to `ECDSA P-384` (`SHA-384`); adopt `ML-DSA-65` / `ML-DSA-87` (or `hybridSign`) for internal PKI, tokens, and release artifacts.
5. **Enforce crypto-agility:** Version all encrypted envelopes, keep automated ACME rotation active, and run `assessQuantumReadiness()` in CI so regressions to RSA or AES-128 are caught automatically.
