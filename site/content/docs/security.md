---
title: "Security policy"
category: "Reference"
summary: "How to report a vulnerability, the threat model and what Vantage guarantees."
source: "SECURITY.md"
---

## Reporting a vulnerability
Don't open a public issue. Use GitHub's private vulnerability reporting ("Report a vulnerability" on the Security tab) or email the maintainer via GitHub.
We aim to reply within 72h and to ship a fix or mitigation within 30 days.

## Supported versions
Only the latest minor release gets security fixes.

## What the tool does with untrusted input

- `scan` reads source files as data: nothing is executed, imported or built. Files over 1 MiB are
  skipped and reported, symlinks are never followed, and deeply nested or
  malformed source is covered by a mutation test (`tests/robustness.rs`).
- Findings carry metadata only: no source text and no key material is printed or uploaded.
- `probe` opens connections only to explicit targets (at most 64, no ranges), sequentially, with one
  overall deadline per connection, and never sends application data. `--allow-file` restricts hosts;
  the MCP server hides `probe` unless an allow-list is given and confines scans to its `--root`.
- Certificates are read, not validated: the probe must see expired and self-signed ones. Do not use it
  as a trust decision.

## Supply chain

CI runs `cargo deny` (advisories, licenses, sources) and `cargo audit`; workflow actions are pinned to
commit SHAs; release binaries carry SHA-256 checksums and build provenance attestations.

## Measured performance (2026-12-04, Apple silicon, release build)

19,886 Go files (564 MB of checked-out repositories) scan in about 21 s using about 107 MB of memory.

Known limit: the MCP server checks a path is inside its root and then scans it, so a caller that can also swap directories for symlinks inside the root between the two steps could escape it. The walker itself never follows symlinks; treat write access to the root as already trusted.
