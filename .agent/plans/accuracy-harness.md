# Go accuracy harness + labelled corpus

## Goal
Measure the Go detector: per-rule and overall precision/recall, parameter accuracy, on (A) synthetic fixtures and (B) pinned real repos. Fail CI on regression. Publish the numbers. Exit target (docs/PLAN.md Phase 2): precision >= 0.9 on the default rule pack; recall reported, not gated.

## Design
- **A. Synthetic fixtures** `bench/synthetic/go/**/*.go`. Expectations are inline, one per line, `// want: <rule_id> key_bits=2048 curve=P-256` (`unknown` allowed). Negative and trap cases (comments, strings, test vectors, vendored, look-alike names) carry no `want`. Exact match required: any missing or extra finding fails.
- **B. Real repos** `bench/corpus.toml`: URL + pinned commit SHA + licence + split (`dev` or `test`). Code is NOT vendored: `scripts/bench-fetch.sh` clones into gitignored `bench/.cache/`. Labels in `bench/labels/<repo>.json`: per finding `file, line, rule_id, verdict (tp|fp), params_correct`, plus `missed[]` for true crypto uses the detector did not report (recall audit).
- **Matching** (file, line, algorithm). Parameter outcome per true positive: `correct | unknown | wrong`. Wrong is counted separately and is worse than unknown (spec invariant).
- **Harness** cargo example `cargo run --example accuracy [-- --synthetic|--corpus]`, no new runtime deps in the shipped binary. Outputs `bench/RESULTS.md` (generated) and `bench/baseline.json`.
- **Gate** `make bench`: synthetic must match exactly; corpus precision/recall may not drop below `baseline.json` (small tolerance) and default-pack precision >= 0.9. Rules under 0.9 are listed and flagged opt-in.
- **Anti-overfitting:** repos split dev/test. Rules are tuned on dev only; test numbers are what we publish. Labels are written before any rule is changed in response.
- **Labelling process:** run vantage, review every finding in context (tp/fp); recall audit by grepping for crypto imports and calls (`crypto/*`, `x/crypto`, circl, TLS configs) and recording misses. Agent-labelled, owner spot-checks ~10% (recorded in the label file). Disagreements recorded, not hidden.

## Steps
- [x] 1. Label syntax + parser: `want:` comment parsing, matching, metrics structs, unit tests (pure logic, no repos)
- [x] 2. Synthetic corpus: ~40 cases covering every current Go rule (positive), plus negative/trap classes; harness `--synthetic` exact-match; fix real detector bugs it exposes (one commit per bug class)
- [x] 3. Corpus manifest + `bench-fetch.sh` (pinned SHAs, licence check, shallow clone); pick 12 repos: Go infra/cloud tools, mix of crypto-heavy and light, sizes small to large, 8 dev / 4 test
- [x] 4. Label dev repos (first pass), `--corpus` mode, per-rule P/R + params report
- [x] 5. Label test repos; baseline.json; `bench/RESULTS.md` generator; `make bench` gate
- [x] 6. Iterate rules on dev only until default pack precision >= 0.9; re-measure on test; list sub-0.9 rules as opt-in (needs a rule `tier` field if any)
- [x] 7. Docs: bench/README (method, limits, how to add repos), ARCHITECTURE, CHANGELOG, DESIGN_DECISIONS (matching rule, split, gate)

## Files touched
`bench/**` (new), `examples/accuracy.rs` (new), `scripts/bench-fetch.sh`, `Makefile` (bench target), `.gitignore` (bench/.cache), docs; `src/detectors/go*.rs` only for bug fixes the harness finds.

## Reused
`detector::scan`, `Finding` and `Registry`, `tests/common` patterns, existing fixture.

## Risks
- Labelling cost and subjectivity: mitigated by written rubric (a "true use" = reachable call or config that selects an algorithm, not tests, comments, docs strings) and spot-checks.
- Overfitting to the corpus: dev/test split, labels frozen before tuning.
- Licence: no third-party code committed; pinned SHAs only; record licence per repo.
- Selection bias: published list of selection criteria; include repos that make us look bad.
- Network in CI: corpus job is opt-in (`make bench-corpus`); synthetic runs in `make check`.
- Single-file analysis misses indirection: recorded as `unknown`, counted in recall, not guessed.

## Test plan
Unit tests for parser/matcher/metrics (known tiny inputs, hand-computed P/R); synthetic suite as a test in `make check`; corpus run reproducible from pinned SHAs; gate verified by a deliberately broken rule failing it.

## Out of scope
Head-to-head vs Trivy/sonar-cryptography (follow-up), second language, `--explain`.
