---
title: "Architecture"
category: "Reference"
summary: "How Vantage is built: the scan pipeline, components and the boundaries between them."
source: "ARCHITECTURE.md"
---

## Overview
Pipeline: walk targets → detectors → normalized findings → writers (CBOM/SARIF/JSON) → policy/diff. Detectors never write output; writers never parse source.

## Components
| Component | Responsibility | Depends on |
|---|---|---|
| finding | Finding model + QuantumExposure | none |
| walk | file discovery: .gitignore, skips .git, no symlinks, sorted, size limit | none |
| detector | `Detector` trait + scan engine (reads files, applies policy, collects issues) | finding, registry, policy, walk |
| detectors/source | tree-sitter queries per language/library API (Go first) | finding |
| probe | live endpoints: hand-built TLS ClientHellos (versions, groups, suites), SSH KEXINIT reader, certificate chains via rustls + x509-parser, SMTP/IMAP STARTTLS, host allow-list; explicit targets only, deadline-bounded (D-016, D-017) | finding, detectors (suite-name parsing) |
| mcp | `vantage mcp`: stdio MCP server wrapping scan (root-confined) and probe (allow-list only); runs the CLI in-process (D-019) |
| detectors | `go` (measured) and `python` (experimental): tree-sitter, import resolution, rule tables; both emit the same Finding model |
| output | writers: JSON, SARIF 2.1.0, CBOM 1.6 | finding, registry, policy |
| registry | algorithm families and PQ parameter sets as embedded versioned data (`data/algorithms.json`) | finding |
| policy | derives exposure, transition dates and NIST level from the registry; milestone mapping later | finding, registry |
| baseline, suppress | baseline identity and diff (fingerprint + ordinal); inline and `.vantage.toml` suppressions with reasons and expiry (D-015) | finding, detector |
| bench | accuracy harness: `// want:` labels, scoring, real-repo corpus, regression gate; library code, not used by `vantage scan` (data in `bench/`) | finding, detector, detectors, registry |
| cli | clap commands, exit codes | all |

## Boundaries
- Only `finding` is shared; detectors and writers don't know each other
- Detectors resolve parameters or emit `unknown`; replacement advice and exposure derivation live in policy data, keyed by `rule_id`
- Finding identity is `Finding::fingerprint()` (no path/line); duplicates across files are disambiguated by ordinal in diff
- Network access only in `detectors/tls`, only to user-listed hosts, rate-limited

## Data flow
1. CLI resolves targets (paths, hosts)
2. Detectors emit findings
3. Policy annotates exposure and milestone
4. Writers serialize; diff compares to baseline

## Cross-cutting
- Errors: `Result` everywhere, no silent catches, exit codes documented · Logging: stderr, levels via flag · Config: file + flags, validated at startup · Auth: none (local tool)
