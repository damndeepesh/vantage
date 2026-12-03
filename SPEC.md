# Spec

## Problem
- Security/PKI leads must prove PQC readiness (US EO 14412: key establishment 2030-12-31, signatures 2031-12-31; OMB M-26-15 inventory 2026-27) but have only spreadsheets, consultants or bundled incumbent suites.
- Open scanners (sonar-cryptography, cbomkit) miss PQ algorithms, report unused parameters, and publish no accuracy numbers.

## Users
- Platform/DevSecOps engineer: find quantum-vulnerable crypto in code and endpoints, in CI, without noise.
- Security architecture/PKI lead: a trusted inventory and evidence trail per regulator milestone.

## Scope
### Must (MVP)
- Source detection for one language first (acceptance: measured precision/recall on a labelled public corpus, published)
- TLS/SSH endpoint probe, reports PQ group support (acceptance: detects X25519MLKEM768 against a known server)
- CBOM (CycloneDX 1.6) + SARIF 2.1.0 + JSON output (acceptance: validates with cyclonedx-cli / GitHub upload)
- Findings carry file/line, algorithm, parameters or `unknown`, quantum exposure, replacement advice, suppress comment
- Baseline + PR diff: "new quantum-vulnerable crypto introduced"
- Policy pack as versioned data (EO 14412 / M-26-15 milestones)
### Later
- More languages (Go, Java, Python, JS), config/IaC and binary scanning, CBOM import/merge (Trivy, cbomkit)
- Hosted evidence tracker, signed CBOM, remediation workflow, reassessment states (closed repo)
- Cloud discovery, ServiceNow/ticketing, SSO, self-hosted collector (only after paying customers)
### Non-goals
- Own crypto primitives or FIPS module, HSM/QRNG/QKD, TLS proxy, container-image scanning (Trivy covers it), fixing code automatically

## Invariants (must always hold)
- Unresolved parameters are `unknown`, never guessed
- No key material or source leaves the machine
- Output is deterministic for the same input
- CBOM has no "quantum-vulnerable" field in spec; exposure derives from algorithm + `nistQuantumSecurityLevel` and lives in versioned policy data

## Constraints
- Apache-2.0 core; paid hosted layer lives in a separate closed repo
- Single static binary; Linux/macOS first
- SARIF limits: 10 MB gzip, top 5,000 results, v2.1.0 only (GitHub docs)
