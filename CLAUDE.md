# Claude Code Guidelines

## About

ts-security is a comprehensive TypeScript cryptographic library providing NIST post-quantum primitives (FIPS 203 ML-KEM-768/1024, FIPS 204 ML-DSA-44/65/87, hybrid X25519MLKEM768 KEM and authenticated encryption, NSA interim ECDSA P-384 + SHA-384, and hybrid dual signatures), authenticated AES-256-GCM encryption, HKDF, SHA-2/SHA-3/BLAKE2b hashing, constant-time HMAC, Argon2id password hashing, and legacy RSA/Ed25519 support. It also includes X.509/ASN.1/PEM utilities, NIST PQC OIDs, and an OS-seeded CSPRNG for browser and Bun/Node.js environments.

## Cryptographic & Post-Quantum Policy

- **Prefer Post-Quantum & CNSA 2.0 Defaults**: Use `X25519MLKEM768` (`hybridEncrypt`/`hybridDecrypt`) or `ML-KEM-768`/`ML-KEM-1024` for key encapsulation/public-key encryption, `ML-DSA-65`/`ML-DSA-87` (or `hybridSign`) for signatures, `ECDSA P-384` + `SHA-384` for interim web TLS certificates, `AES-256-GCM` for symmetric encryption, `SHA-384`/`SHA-512`/`SHA3-384` for hashing, and `Argon2id` for passwords.
- **Treat RSA as Legacy-Only**: Do not introduce RSA for new features; retain `packages/rsa` only for legacy interoperability and keep migration guidance in `docs/guide/post-quantum-migration.md` current.
- **Constant-Time & Authenticated Only**: Never introduce unauthenticated symmetric modes (ECB/CBC without MAC) or non-constant-time secret/tag comparisons.

## Linting

- Use **pickier** for linting — never use eslint directly
- Run `bunx --bun pickier .` to lint, `bunx --bun pickier . --fix` to auto-fix
- When fixing unused variable warnings, prefer `// eslint-disable-next-line` comments over prefixing with `_`

## Frontend

- Use **stx** for templating — never write vanilla JS (`var`, `document.*`, `window.*`) in stx templates
- Use **crosswind** as the default CSS framework which enables standard Tailwind-like utility classes
- stx `<script>` tags should only contain stx-compatible code (signals, composables, directives)

## Dependencies

- **buddy-bot** handles dependency updates — not renovatebot
- **better-dx** provides shared dev tooling as peer dependencies — do not install its peers (e.g., `typescript`, `pickier`, `bun-plugin-dtsx`) separately if `better-dx` is already in `package.json`
- If `better-dx` is in `package.json`, ensure `bunfig.toml` includes `linker = "hoisted"`

## Commits

- Use conventional commit messages (e.g., `fix:`, `feat:`, `chore:`)
