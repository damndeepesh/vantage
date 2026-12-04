# Vantage

Find the cryptography a quantum computer could break, in your code and on your servers, and track the fix.

## Why
- Mandates are dated (US EO 14412: 2030/2031) but most teams have no inventory
- Existing open scanners miss post-quantum algorithms and publish no accuracy
- Vantage reports only what it can resolve and publishes its precision/recall

## Quickstart
Early build: the scan pipeline and JSON output work; language detectors land next (Go first). Build and run:
```bash
make build && ./target/release/vantage scan .
```
Exit codes: 0 complete, 1 failure, 3 partial scan (some files skipped; see `issues`).

## Using it in CI

```sh
vantage scan . --baseline-write vantage-baseline.json     # once, on the main branch
vantage scan . --baseline vantage-baseline.json --fail-on vulnerable   # on every PR
```

Only findings that are new since the baseline are reported. Identity ignores file and line, so
moving or reformatting code does not make old findings new. Exit codes: 0 ok, 1 error,
3 incomplete scan, 4 new findings matched `--fail-on` (`vulnerable` or `any`).

Suppress a finding with a reason, and optionally an expiry:

```go
// vantage:ignore go.rsa.GenerateKey reason="legacy HSM, ticket 42" expires=2027-03-01
```

or in `.vantage.toml` at the scan root:

```toml
[[suppress]]
rule = "go.rsa.GenerateKey"
path = "legacy/"            # a file, or a directory prefix ending in /
reason = "vendored code"
expires = "2027-03-01"
```

A suppression without a reason makes the scan incomplete (exit 3). An expired or unused one is
reported on stderr and in the JSON `notes`. Suppressed findings stay in JSON and SARIF, marked;
the CBOM leaves them out.

## Features (planned, see ROADMAP.md)
- Source detection, TLS/SSH endpoint probe, CBOM (CycloneDX) + SARIF output, PR diff, policy packs

## Docs
- Architecture: ARCHITECTURE.md
- Contributing: CONTRIBUTING.md

## License
Apache-2.0 © 2026 Deepesh Gupta
