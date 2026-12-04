---
name: crypto-inventory
description: Inventory quantum-vulnerable cryptography (RSA, ECDSA, ECDH, DH, weak hashes, legacy TLS/SSH) in Go code and live endpoints using the vantage MCP server. Use when asked what crypto a repo or host uses, whether it is post-quantum ready, or to check that a change adds no new vulnerable crypto.
---

Use the `vantage_scan` tool instead of reading source and guessing: it is deterministic and
reports algorithm, key size or curve, location, exposure and a stable fingerprint.

- Scan the project, then report findings grouped by algorithm. Quote the tool's `unknown` values as
  unknown; never fill in a key size or curve it did not report.
- To review a change, scan with `baseline` set to the committed baseline file and `fail_on` set to
  `vulnerable`; `exit_code` 4 means the change adds new vulnerable crypto.
- `exit_code` 3 means the scan was incomplete (see `issues`); say so instead of calling it clean.
- Use `vantage_probe` only for hosts the user named and the operator allow-listed.
- Findings are evidence of what exists, not a certificate that anything is "quantum-safe".
