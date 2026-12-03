# TODO

## MVP
- [ ] Finding model: parameters (key size, curve, mode), confidence, replacement advice
- [ ] Walker with .gitignore support
- [ ] JSON writer
- [ ] CBOM 1.6 writer, validated against the official schema in tests
- [ ] SARIF 2.1.0 writer
- [ ] First-language detector (tree-sitter) + fixtures
- [ ] Labelled corpus + precision/recall harness
- [ ] TLS/SSH probe with PQ group detection (confirm codepoints in RFC 10024)
- [ ] Baseline + PR diff
- [ ] Policy pack v1 (EO 14412 / M-26-15)
- [ ] GitHub composite Action

## Research backlog (gates Phase 4 policy pack)
- [x] IR 8547 RSA key-transport and DSA rows
- [ ] CNSA 2.0 per-category dates from the NSA document
- [ ] Confirm OIDs (CSOR) and TLS hex codepoints (IANA CSV)
- [x] Rust, Go/Python, Node RSA/WebCrypto, OpenSSL legacy identifiers (docs/DETECTION-CATALOG.md; per-language [U] gaps remain)
