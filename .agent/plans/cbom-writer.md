# CBOM 1.6 writer + schema validation

## Goal
`vantage scan <path> --format cbom` emits CycloneDX 1.6 CBOM (cryptographic-asset components). CBOM and SARIF output validate against the official JSON schemas in tests.

## Steps
- [x] 1. Vendor schemas to `tests/schemas/` (bom-1.6, spdx, jsf-0.82, sarif-2.1.0) with a README noting source URL, fetch date, licenses (Apache-2.0 CycloneDX, OASIS SARIF)
- [x] 2. Add dev-dependency `jsonschema` (justify in DESIGN_DECISIONS.md); test helper that validates a document, offline (local $ref resolution)
- [x] 3. SARIF schema-validation test (existing writer, Go fixture + empty + issues)
- [x] 4. `src/output/cbom.rs`: one `cryptographic-asset` component per distinct (algorithm, params); occurrences carry file/line; `unknown` params omitted, never guessed; `nistQuantumSecurityLevel` from policy; deterministic bom-ref; no timestamp/serial unless derived from content (determinism invariant)
- [x] 5. Wire `Format::Cbom` in cli.rs; e2e test on Go fixture
- [x] 6. Docs: ARCHITECTURE, CHANGELOG, TODO tick; DESIGN_DECISIONS entry (component grouping, determinism)

## Reuse
registry/policy (nist level), Finding::fingerprint, output::json pattern, Algorithm::name

## Risks
- CBOM `algorithmProperties` enums are strict (primitive, mode, curve naming): map only what the schema allows, else omit
- CycloneDX requires `serialNumber`/`metadata.timestamp` only optionally: omit to keep output deterministic
- `jsonschema` pulls many deps: dev-only
- Schema size (~260 KB) in repo: acceptable for tests

## Test plan
Schema validation of CBOM (fixture, empty, unknown params), occurrence grouping, determinism, e2e CLI.
