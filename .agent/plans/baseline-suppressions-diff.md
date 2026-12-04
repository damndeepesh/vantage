# Baseline, suppressions, PR diff

Goal: a team can run `vantage` in CI and fail a PR only for NEW quantum-vulnerable crypto, with
reviewed, expiring suppressions. Without this the scanner is a report, not a gate.

## Behaviour
- `vantage scan <path> --baseline-write <file>`: save current findings as a baseline (JSON, sorted,
  one entry per finding: fingerprint, ordinal, rule_id, algorithm, path, line for humans only).
- `vantage scan <path> --baseline <file>`: report only findings absent from the baseline, plus a
  summary of fixed ones. Identity = fingerprint + ordinal within identical fingerprints (D-004:
  path and line are excluded, so line churn and file moves do not make old findings "new").
- `--fail-on <exposure>` (e.g. `high`): exit 4 when a NEW finding is at or above that exposure.
  Default: never fail on findings (exit codes 0/1/2/3 unchanged).
- Suppressions: `// vantage:ignore <rule_id> reason="..." [expires=YYYY-MM-DD]` on the finding line
  or the line above; and `.vantage.toml` `[[suppress]]` (rule, path glob, reason, expires).
  A suppression without a reason is an error. An expired one stops suppressing and is reported.
  Suppressed findings are kept in output with `suppressed: {reason, expires}` (never silently dropped);
  SARIF uses its native `suppressions` property, CBOM omits them.
- Test-path classification already lowers confidence; no change.

## Steps (each ends with make check + wip commit)
1. [x] `src/baseline.rs`: baseline model, ordinal assignment, load/save, validation, stable ordering. Tests: line churn, file move, duplicate fingerprints, corrupt file.
2. [x] `src/diff.rs`: new / fixed / unchanged sets from baseline vs current. Tests incl. ordinal edge cases.
3. [x] CLI: `--baseline-write`, `--baseline`, `--fail-on`, exit code 4; JSON gains `diff` block. Integration tests on a temp git-less dir.
4. [x] `src/suppress.rs`: inline comment parser (Go `//` comments, via the detector's comment nodes, not regex over source) + `.vantage.toml`; expiry with injectable clock. Tests: missing reason, expired, wrong rule, string literal containing the marker.
5. [x] Writers: JSON `suppressed`, SARIF `suppressions`; schema-validation tests still green.
6. [x] Docs: README usage, SPEC, D-015, CHANGELOG; run on 3 corpus repos twice (determinism) and on a real before/after commit pair.

## Reuse
Finding::fingerprint, QuantumExposure ordering, output writers, accuracy corpus for determinism checks.

## Risks
- Ordinal identity breaks if two identical findings reorder: order by (path, line) deterministically and test it.
- `.vantage.toml` adds a dependency (toml): justify in D-015 or use JSON to avoid it.
- Suppression-by-comment needs comment positions from tree-sitter; Go only for now.

## Test plan
Unit per module; CLI integration; SARIF schema validation with suppressions present; real commit-pair diff on a corpus repo.
