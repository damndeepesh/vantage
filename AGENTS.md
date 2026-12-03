# Vantage

Open-source CLI that inventories quantum-vulnerable cryptography in source code and live TLS/SSH endpoints, for security and PKI teams.

## Stack
- Rust 2024 (MSRV 1.85) · no DB · cargo test · rustfmt + clippy (`-D warnings`)
- crate `vantage-crypto`, binary `vantage`, Apache-2.0, open-core

## Commands
- `make setup`: install rustfmt/clippy, fetch deps
- `make dev`: run `vantage --help`
- `make fmt`: format
- `make check`: fmt-check + clippy + tests (must pass before push)
- `make build`: release build

## Layout
- `src/finding.rs`: normalized Finding model (every detector emits it, every writer reads it)
- `src/main.rs`: CLI entry
- See ARCHITECTURE.md for boundaries and data flow.

## Rules
- Read `.agent/state.yaml` + TODO.md before working. Keep them current per `.agent/README.md`.
- Scope → SPEC.md. Past decisions → DESIGN_DECISIONS.md (don't re-litigate).
- Never guess a parameter: unresolved key size/curve/mode = `unknown`, never a default.
- Never print or upload key bytes or source; findings carry metadata only.
- Don't copy code or rules from GPL/unlicensed projects (cryptobom-forge, CryptoGuard, Semgrep rules).
- Don't claim "quantum-safe"; claim inventory and evidence.
- Research inputs: `~/claudeResearch/pqc-saas-product-2026-12-03`, `~/Documents/founder-reports/pqc-*-2026-12-04.md`.
