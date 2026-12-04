# Plan: finding model with parameters, confidence, location

## Goal
Replace the stub `Finding` with the real shared model, so detectors, writers and policy can be built in parallel against one contract. Enforce the invariant: unresolved parameters are `unknown`, never guessed.

## Design (src/finding.rs, split into src/finding/ only if >300 lines)
- `Param<T>`: `Known(T)` | `Unknown`. Serializes as the value or the string `"unknown"`. No `Default`, no `From<Option<T>>` that hides unknowns silently.
- `Algorithm`: family enum (Rsa, Ecdsa, Ecdh, Dh, Dsa, Ed25519, X25519, Aes, ChaCha20, Sha1, Sha2, Sha3, Md5, Hmac, MlKem, MlDsa, SlhDsa, Hybrid(String), Other(String)). `#[non_exhaustive]`.
- `Usage`: KeyExchange | Signature | Encryption | Hash | Mac | Kdf | Random | Other.
- `Params`: `key_bits: Param<u32>`, `curve: Param<String>`, `mode: Param<String>`.
- `Confidence`: High | Medium | Low (detector's confidence the match is real crypto use).
- `Location { path: String, line: u32, column: Option<u32> }`. Paths stored relative, forward slashes.
- `Finding { rule_id, algorithm, usage, params, exposure, confidence, location, symbol: Option<String>, evidence_hash: Option<String> }`. `evidence_hash` is a detector-computed hash of the normalized snippet; the snippet itself is never stored.
- `Finding::fingerprint()`: SHA-256 over rule_id | algorithm | symbol | evidence_hash (never path or line, so it survives renames and line churn), hex of first 16 bytes. Duplicate identical findings in different files get disambiguated by ordinal in the diff phase. New dependency `sha2` (RustCrypto, MIT/Apache), logged as D-004. No source snippet field (invariant: no source leaves the machine). `exposure` is set by policy later; detectors emit `Unknown`.
- Replacement advice is NOT on the finding: it lives in policy data keyed by `rule_id` (single source of truth).
- Deterministic ordering: `Ord` on Location, `Vec<Finding>` sorted by (path, line, rule_id) via one `sort_findings` fn.

## Steps
- [x] Branch `feature/finding-model`, set state.yaml
- [x] `Param<T>` + serde + tests (known, unknown, round-trip)
- [x] `Algorithm`, `Usage`, `Params`, `Confidence`, `Location`
- [x] `Finding` + `fingerprint()` + `sort_findings` + `Finding::new`
- [x] Tests: fingerprint stable under path/line change, differs by algorithm/symbol, JSON shape snapshot, unknown never becomes a number, sort is deterministic, path normalization
- [x] Update TODO.md (tick, add "exposure derivation in policy" item), CHANGELOG, state.yaml
- [x] `make check`, commit `feat: finding model`

## Files touched
src/finding.rs, TODO.md, CHANGELOG.md, .agent/state.yaml, ARCHITECTURE.md (one line on advice living in policy)

## Reused
Existing `QuantumExposure` and serde setup. No new dependencies.

## Risks
- Over-modelling: keep to what writers need now (CBOM algorithmProperties: primitive, parameterSetIdentifier, curve, mode, classicalSecurityLevel, nistQuantumSecurityLevel). Extend later, `#[non_exhaustive]` allows it.
- `Hybrid(String)`/`Other(String)` allow free text; writers must map unknown names conservatively.

## Test plan
Unit tests only (pure data). Key test: serializing a finding with unresolved key size emits `"unknown"`, and deserializing is not required.
