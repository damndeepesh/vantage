# Design Decisions

Append-only. To change one, add a new entry that says "Supersedes D-NNN".

## D-000 Market thesis (2026-12-04)
- Context: PQC key exchange is free by default; Trivy added opt-in crypto inventory (PR merged 2026-09-29); IBM/PQCA tools have open accuracy gaps; no scanner publishes accuracy.
- Decision: build an open, accurate source+endpoint scanner, with evidence/diff as the paid layer.
- Why: see ~/Documents/founder-reports/pqc-wedge-founder-2026-12-04.md (49/100, validate with buyers first).
- Rejected: generic PQC platform, HSM/QRNG, TLS proxy, container scanning.

## D-001 Rust (2026-12-04)
- Context: single-binary CLI that parses source and probes TLS.
- Decision: Rust 2024, tree-sitter for parsing, hand-rolled ClientHello for probing.
- Why: static binary, memory-safe, tree-sitter bindings, crates verified current and permissive; rustls PQ needs aws-lc-rs (C toolchain).
- Rejected: Go (weaker parsing story for this), Python (distribution).

## D-002 Apache-2.0, open-core (2026-12-04)
- Context: adoption and patent grant; hosted evidence layer is the paid part.
- Decision: Apache-2.0 core; hosted layer in a separate closed repo.
- Why: patents + business adoption; AGPL would hurt CI adoption.
- Rejected: MIT, AGPL-3.0.

## D-003 Name: Vantage (2026-12-04)
- Context: plain "vantage" is taken on crates.io; compound names checked 2026-12-04.
- Decision: product Vantage, crate `vantage-crypto`, binary `vantage`, domain vantagecrypto.dev (unregistered per DNS, confirm at a registrar).
- Why: clear, no "quantum-safe" claim. Trademark search not done.
- Rejected: ciphermap, meridian (user choice).

## D-004 Finding model and fingerprint (2026-12-04)
- Context: detectors, writers and policy build against one contract; baselines and SARIF need a stable identity.
- Decision: `Param<T>` (Known/Unknown, no Default); no source snippet stored, only `evidence_hash`; fingerprint = SHA-256(rule_id, algorithm, symbol, evidence_hash), length-prefixed, first 16 bytes hex, excluding path and line; advice and exposure live in policy, not on the finding. New dependency `sha2` (RustCrypto, MIT/Apache) for a stable hash across Rust versions.
- Why: enforces "never guess a parameter" in the type; survives renames and line churn; keeps source off the finding.
- Rejected: `std` DefaultHasher (not stable across releases), including the path (breaks on rename), storing snippets (leaks source).
