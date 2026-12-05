# Changelog

Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) · Versioning: [SemVer](https://semver.org/).

## [Unreleased]
### Added
- Config scanning: signature-algorithm lists, alias combinations, `MaxProtocol`, Apache `SSLOpenSSLConfCmd`, templates, any `.conf`/`.cnf`; benchmark `make bench-config`
- Scan config files: nginx, Apache, OpenSSH and openssl.cnf crypto settings
- Certificates: DSA-with-SHA2, OIW DSA and RSA/ECDSA-SHA224 signature OIDs
- Scan key and certificate files: PEM/DER certificates, requests, public and private keys, DH parameters, SSH keys
- Release notes for v0.1.0 in docs/releases/
- Published to crates.io as `vantage-crypto` (binary `vantage`)
- CI: MSRV, rustdoc, release-binary smoke test and a nightly real-repo accuracy gate; `dev` branch
- README rewritten; reference material moved to docs/USAGE.md
- `probe`: TLS 1.2 cipher-order preference (server or client decides)
- Go: exact SSH and JOSE algorithm names as string literals (low confidence); age, nkeys, nacl/box rules
- `[policy]` in `.vantage.toml`: default gate, key-size floor and denied algorithms
- Python detector (experimental): cryptography, PyCryptodome, hashlib, paramiko, PyJWT
- Rules: `crypto.SHA1`/`MD5`, ML-DSA x509 constants, x/crypto/ssh algorithm constants, go-jose and golang-jwt algorithms
- `--fail-on weak` and parameter-aware weakness (RSA/DH/DSA < 2048 bits, curves < 224 bits)
- `vantage mcp`: MCP server (scan, and probe when an allow-list is given) and an agent skill
- GitHub Action (`action.yml`), release workflow with checksums and provenance, `cargo deny`/`audit` in CI, pinned workflow actions
- `probe`: server certificate chains (key algorithm and size or curve, signature algorithm, SHA-1/MD5 flagged), STARTTLS for `smtp://` and `imap://`, `--allow-file`
- `vantage probe`: live TLS (versions, key-exchange groups incl. post-quantum hybrids, TLS 1.2 suites) and SSH (KEXINIT kex, host-key, legacy ciphers) inventory, with the same baseline, suppression and output formats as `scan`
- `--baseline-write`, `--baseline`, `--fail-on` (exit 4), inline `// vantage:ignore` and `.vantage.toml` suppressions with mandatory reasons and optional expiry; SARIF `suppressions`; JSON `diff` and `notes`
- Go detector: `crypto/tls` cipher-suite constants (one finding per named algorithm) and `elliptic.P224/P256/P384/P521()` curve values; blind-benchmark overall recall 24.3% -> 38.1%
- Blind benchmark: independent labels for 72 sampled files across 18 repos (6 fresh holdout repos), `--blind` scoring, `known_gap` ruling; first run 100% in-scope recall, 24.3% overall recall
- Real-repository accuracy benchmark: 12 pinned Go repositories, hand-reviewed labels, regression gate (`make bench-corpus`), generated `bench/RESULTS.md`, `docs/COVERAGE.md`
- Accuracy harness (`src/bench`, `cargo run --example accuracy`, `make bench`): inline `// want:` labels, per-rule precision/recall, parameter correct/unknown/wrong, confidence calibration; synthetic Go corpus (`bench/synthetic/go`) enforced exactly by `make check`
- `--format cbom` (CycloneDX 1.6 cryptographic-asset components with occurrences); CBOM and SARIF output are validated against the official schemas in tests
- `--format sarif` (SARIF 2.1.0, 5,000-result cap, skipped files as notifications)
- Initial project scaffold
- Go detector: files using Go 1.26 `new(expr)` no longer make the scan partial; a parse fallback handles them (199 -> 1 affected files on the benchmark corpus, the remaining one is invalid Go)
- Go detector: `crypto/x509` algorithm constants (`SHA256WithRSA`, `ECDSAWithSHA384`, `PureEd25519`, `x509.RSA`, ...) and RSA/EC key parse and marshal helpers; 620 new findings on the benchmark corpus
- Go detector: ML-DSA (`crypto/mldsa`) is now detected (GenerateKey, NewPrivateKey, NewPublicKey, Verify, with parameter set), as are `ecdsa.ParseUncompressedPublicKey` and `elliptic.GenerateKey`
- Go detector: a local variable, parameter or range/type-switch binding that is in scope and shadows an imported crypto package is no longer reported; the check is scope-aware, so `sha1 := sha1.New()` and a later same-name local are still detected (found by the accuracy harness)
- Go detector: RSA, ECDSA, ECDH/X25519, Ed25519, DSA, ML-KEM, TLS hybrid groups, DES/3DES/RC4, MD5, SHA-1, with key size, curve and parameter set where statically known
- `vantage scan <path>` with JSON output (schema v1), `.gitignore`-aware file walker, `Detector` interface and scan engine; exit codes 0 complete, 1 failure, 3 partial scan
- Algorithm registry (`data/algorithms.json`, 18 families, 18 post-quantum parameter sets) with validation, and policy deriving quantum exposure, NIST level and IR 8547 transition years
- Finding model: `Param<T>` (known or unknown), algorithm family, usage, confidence, location, stable fingerprint, deterministic sort

### Fixed
- A config file with a stray non-UTF-8 byte is scanned, not silently skipped
- Deprecated protocol versions (TLS 1.0/1.1, SSLv2/SSLv3) are now `weak`, including from the live probe
- Scans no longer depend on the machine's global git ignore
- Test fixtures: the throwaway TLS test keys were missing from git (global ignore), failing CI
- Unaliased imports of `/vN` module paths bound the wrong package name, hiding every use
