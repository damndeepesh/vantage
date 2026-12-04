# TODO

## MVP
- [x] Finding model: parameters (key size, curve, mode), confidence, replacement advice
- [x] Suppressions (reason + expiry; inline and .vantage.toml, D-015)
- [ ] Partial-scan semantics: per-file timeout (size limit, skipped-file issues and exit code 3 done)
- [x] Walker with .gitignore support
- [x] JSON writer
- [x] CBOM 1.6 writer, validated against the official schema in tests
- [x] SARIF 2.1.0 writer (validated against official schema)
- [x] First-language detector (Go, tree-sitter) + fixtures; coverage gaps in bench/README.md
- [x] Labelled corpus + precision/recall harness (synthetic + 12 pinned repos, gate in `make bench-corpus`; owner spot-check of labels and an independent recall sample still open)
- [x] TLS/SSH probe with PQ group detection (D-016); certificates, STARTTLS (SMTP, IMAP) and --allow-file done (D-017); IKEv2 open
- [x] Baseline + diff + --fail-on (D-015); PR comment comes with the GitHub Action
- [ ] Policy pack v1 (EO 14412 / M-26-15)
- [ ] GitHub composite Action

## Research backlog (gates Phase 4 policy pack)
- [x] IR 8547 RSA key-transport and DSA rows
- [ ] CNSA 2.0 per-category dates from the NSA document
- [x] Confirm OIDs (CSOR) and TLS codepoints (IANA CSV): verified 2026-12-04; pre-hash ML-DSA/HashSLH-DSA OIDs still to capture
- [x] Rust, Go/Python, Node RSA/WebCrypto, OpenSSL legacy identifiers (docs/DETECTION-CATALOG.md; per-language [U] gaps remain)
- [x] GitHub Action + release pipeline written and locally tested (D-018); real release + SARIF upload unverified until a remote exists
- [ ] Python: labelled accuracy corpus before quoting numbers; key loading, ssl constants
- [ ] IKEv2 probe: needs a strongSwan instance to verify against (D-022)

