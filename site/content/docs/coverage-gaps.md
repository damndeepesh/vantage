---
title: "Coverage gaps"
category: "Reference"
summary: "The crypto APIs the Go detector does not look at yet, measured on pinned repositories."
source: "docs/COVERAGE.md"
---

Measured 2026-12-04 on the 12 pinned repositories in `bench/corpus.json`
(`python3 bench/tools/uncovered.py <repo>...`). Counts are **references** to crypto packages
whose (package, identifier) has no rule in `src/detectors/go_rules.rs`. They include types and
constants, so read them as "API surface we do not look at", not as missed findings.

| References | Package | What it hides |
|---:|---|---|
| 7,594 | `crypto/x509` | Certificate and CSR creation and parsing: signature algorithm and key type of every certificate (`x509.SHA256WithRSA`, `CreateCertificate`, `ParsePKCS1PrivateKey`). The largest single gap. |
| 2,425 | `crypto/tls` | Cipher-suite constants (`TLS_ECDHE_RSA_WITH_...`), versions, `Config` choices. Only key-exchange groups are covered. |
| 1,186 | `golang.org/x/crypto/ssh` | Key and certificate algorithm constants are now covered; signers, key exchange and cipher lists are not. |
| 589 | `crypto/elliptic` | Curve references outside the covered calls (`elliptic.P256()` passed through variables or config). |
| 355 | `crypto/sha256` and friends | Hash choices; not quantum-vulnerable, but part of an inventory. |
| 65 | `crypto/cipher`, `crypto/aes`, `crypto/hmac` | Symmetric and MAC primitives. |
| n/a | third-party libraries | go-jose and golang-jwt algorithm constants are covered; `certmagic`, TPM and cloud KMS SDKs, age, nkeys, hpke are not. |
| n/a | method calls | `key.Sign(...)`, `priv.Decrypt(...)` on values: needs type information, which single-file tree-sitter analysis does not have. |

The headline number is the first row: **the detector sees key generation and signing calls, not
the algorithms inside certificates**. Closing `crypto/x509` is the highest-value next detector
work, ahead of a second language.

## Found by the benchmark and fixed

- `crypto/mldsa` (ML-DSA, FIPS 204) had no rules although 104 files in 5 of 12 repositories
  already import it. Rules for `GenerateKey`, `NewPrivateKey`, `NewPublicKey` and `Verify` were
  added, reading the parameter set from `mldsa.MLDSA44()/65()/87()`.
- `ecdsa.ParseUncompressedPublicKey` and `elliptic.GenerateKey` were missing.
- A locally shadowed import (`rsa := ring{}; rsa.GenerateKey()`) produced a false positive.

- Rules added after the fresh-repository run: `crypto.SHA1`/`crypto.MD5`, `x509.MLDSA*`, standalone
  `mldsa.MLDSA*()`, x/crypto/ssh algorithm constants, go-jose/golang-jwt constants.
- An unaliased import of a `/vN` path bound `v5` instead of the package name; fixed.

- Whole-literal SSH and JOSE algorithm names (low confidence); age, nkeys and nacl/box calls.

## Known limitations

- **Go 1.26 `new(expr)`** (for example `new(10)`) is not parsed by tree-sitter-go 0.25, the
  newest release. On a parse error the detector retries with `new(` spelled as a same-length call
  (`nex(`), so offsets stay valid. This took the corpus from 199 files with parse errors to 1,
  and that one is a generic method, which Go itself rejects. Other post-1.26 syntax would still
  surface as a partial scan (exit code 3).
- `crypto/hpke` constants (`hpke.KEM_X25519_HKDF_SHA256`) are not covered.
- Files over 1 MiB are skipped and reported.
