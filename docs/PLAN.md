# Vantage: build plan by phases (2026-12-04)

Product: open-source (Apache-2.0) CLI that inventories quantum-vulnerable cryptography in source code and live TLS/SSH endpoints, emits CycloneDX CBOM + SARIF, diffs per PR, maps findings to deadlines; paid hosted evidence layer later. Why and for whom: `~/Documents/founder-reports/pqc-wedge-founder-2026-12-04.md` (49/100, validate with buyers first). Domain facts: `docs/PQC-KNOWLEDGE.md` (evidence tags [P]/[L]/[U]).

## 0. Principles (apply to every phase)
1. **Trust is the product.** Unresolved parameter = `unknown`, never guessed. No finding without file/line, algorithm, confidence. No "quantum-safe" claims.
2. **Accuracy before breadth.** The precision/recall harness lands before the second language. Nobody publishes crypto-detection accuracy; ours is the differentiator.
3. **No source or key material leaves the machine.** Findings are metadata only.
4. **Rules are data, not code.** Algorithm registry, exposure rules, replacement advice, milestone mapping are versioned data files with source URL, evidence tag, `verified_on`. [U] rules stay out of the default pack.
5. **Don't build what's free.** Container/filesystem inventory = import Trivy/cbomkit output.
6. **One feature per branch**, tests, `make check` green, `wip:` checkpoints; ship small.
7. **Market gates are real.** Phases 3+ depend on buyer evidence from Phase 0, not on enthusiasm.

## 1. Phase map
| # | Phase | Weeks | Output | Gate to continue |
|---|---|---|---|---|
| 0 | Validate buyers (parallel with everything) | 1-8 | 20 interviews, outreach list, price test | ≥8 name a budget owner + current workaround; ≥3 would pay (else stop at OSS) |
| 1 | Core model, registry, writers | 1-3 | Finding model, algorithm registry (data), JSON/CBOM/SARIF writers, walker, CLI | CBOM validates against official schema; SARIF uploads |
| 2 | First detector + accuracy harness | 3-6 | Detector for language #1, labelled corpus, P/R report | Published P/R on ≥50 labelled repos; findings explainable |
| 3 | Endpoint probe (TLS/SSH/certs) | 6-8 | PQ group detection, SSH KEX list, cert parsing | Matches known servers (Cloudflare PQ yes, classical-only no) |
| 4 | Policy, baseline, diff | 8-10 | Policy pack v1, baseline file, PR diff, exposure scoring | Diff stable across runs; every rule cites a source |
| 5 | CI packaging + v0.1 launch | 10-12 | GitHub composite Action, SARIF, release pipeline, docs, benchmark post | Fresh-machine install <60s; HN/PKI launch done |
| 6 | Coverage expansion | 12-20 | Languages #2-#4, config/IaC, binary strings, CBOM import | Each language ships only with its own P/R numbers |
| 7 | Hosted evidence layer (closed repo) | 14-26 | History, tracker, reassessment states, exports, signed CBOM | ≥3 design partners committed (Phase 0 gate) |
| 8 | Enterprise & scale | 26+ | SSO, roles, audit trail, ticketing, cloud discovery, collector | Paying customers asking for each item |

## 2. Phase details

### Phase 0: validate buyers (runs alongside)
- Deliverables: interview script, target list (federal suppliers, regulated finance, PKI/platform leads), notes log, price-test sheet ($5-30k/yr team tier vs $250k anchor).
- Questions: who owns PQC? what do you use today (spreadsheet, consultant, Palo Alto/DigiCert/Keyfactor)? what would make you pay? when does budget open (2028-29?)?
- Exit: gate in the phase map. Kill criteria (from research): no budget owner, "our vendor covers it", FAR proposed rule weak or slips past Q1 2027, hyperscaler/Palo Alto/Wiz ships free accurate inventory.
- Cost: your time, no code. Do not skip: the red team's top pre-mortem is "no paid buyer".

### Phase 1: core model, registry, writers
- Deliverables
  - `Finding` model with `Param<T>` (Known/Unknown), `Algorithm`, `Usage`, `Confidence`, `Location` (plan: `.agent/plans/finding-model.md`)
  - Algorithm registry (`data/algorithms.*`): family, status (vulnerable/weakened/resistant/unknown), NIST category, OID, source tag. Seed from PQC-KNOWLEDGE §2-3
  - Exposure derivation in `policy` (not in detectors)
  - Walker (ignore-crate semantics), JSON writer, **CBOM 1.6 writer** (cryptoProperties: assetType, algorithmProperties incl. `nistQuantumSecurityLevel`, `classicalSecurityLevel`, protocolProperties, certificateProperties), **SARIF 2.1.0 writer** (respect 10 MB / 5,000-result limits)
  - CLI: `vantage scan <path>`, `--format json|cbom|sarif`, exit codes
- Exit: CBOM validates with cyclonedx-cli against the official 1.6 schema in CI; SARIF accepted by GitHub code scanning on a test repo; deterministic output (same input, same bytes); 100% of enum paths tested.
- Dependencies: none new beyond clap/serde (+ `ignore`, serde-sarif if kept after review).
- Risks: over-modelling (mitigate: `#[non_exhaustive]`, only fields writers need).

### Phase 2: first detector + accuracy harness (the differentiator)
- Pick language #1 by Phase 0 evidence (Go default: infrastructure/cloud tools; weakest in sonar-cryptography). Rust implementation, tree-sitter queries.
- Deliverables
  - Detector: RSA/ECDSA/ECDH/DH/DSA/Ed25519/X25519, AES modes, SHA-1/MD5, PQ (ML-KEM/ML-DSA) usage; resolves key size/curve/mode from constants and literals, else `unknown`
  - Fixtures per rule (positive, negative, comment/string/test-vector traps, vendored code)
  - **Labelled corpus** (≥50 repos / ≥N hand-labelled uses, published) and a harness reporting per-rule and per-language precision/recall
  - Head-to-head run vs sonar-cryptography/cbomkit and Trivy on the same corpus (run their tools; copy nothing)
- Exit: published numbers; every finding has `--explain`; false-positive classes documented; target set after the first corpus run (no invented target).
- Risks: grammar staleness (tree-sitter-java last released 2024-12-21), single-file analysis misses indirection (record as `unknown`, not guess), labelling cost.
- Licence guard: do not copy from GPL (cryptobom-forge, CryptoGuard) or unlicensed code (java-sec-code); BenchmarkJava (GPL-2.0) is input only.

### Phase 3: endpoint probe
- Deliverables: TLS probe (hand-rolled ClientHello, no heavy TLS stack): offer PQ group + key_share, read ServerHello/HelloRetryRequest; records negotiated group, version, cipher, cert chain (x509-parser); SSH KEXINIT name-list reader (flags `mlkem768x25519-sha256`, `sntrup761x25519-sha512`, classical-only); host allow-list file, rate limit, timeouts, no port-scan mode.
- Exit: against known servers (a Cloudflare host with PQ, a classical-only host, an OpenSSH 10 and older SSH server) results match; codepoints re-confirmed against RFC 10024/IANA CSV; ML-DSA sig-scheme codepoints marked draft.
- Risks: middleboxes dropping large hybrid ClientHellos (no failure-rate data found): add fallback hello and report both; legal: scan only listed hosts and say so in docs.

### Phase 4: policy, baseline, diff
- Deliverables: policy pack v1 as data: EO 14412/M-26-15 (2030-12-31 key establishment, 2031-12-31 signatures, TLS 1.3 by 2030-01-02), NIST IR 8547 (deprecated after 2030, disallowed after 2035), UK NCSC (2028/2031/2035), EU (end-2026 start, end-2030 high-risk); each rule: source URL, evidence tag, `verified_on`. Baseline file; PR diff "new quantum-vulnerable usage introduced"; suppress comments and a documented `.vantage.toml`.
- Exit: CNSA 2.0 and India rules excluded until read from primary text; stable fingerprint (path/line churn does not reopen findings); diff tested on real PR histories.
- Risks: regulatory dates change (FAR rule due ~2026-12-19): policy updates ship as data releases, not code.

### Phase 5: CI packaging + v0.1 launch
- Deliverables: composite GitHub Action that downloads a checksummed release binary (Linux/macOS), SARIF upload, PR comment with diff; release pipeline (signed binaries, provenance, SBOM of vantage itself); docs site/README with demo; benchmark post with corpus + numbers; `cargo install vantage-crypto`.
- Exit: install-to-first-result <60s on a clean machine; action works on a public test repo; security.md and vulnerability reporting enabled; make repo public.
- Launch: HN, PKI Consortium community, r/netsec. Draft posts only; nothing posted without your explicit go.

### Phase 6: coverage expansion
- Order by Phase 0 demand: languages (Java, Python, JS/TS), config/IaC (nginx, sshd, k8s, terraform), binary strings/symbols (object/goblin), CBOM import/merge (Trivy, cbomkit), more SSH/IKEv2.
- Each addition ships with fixtures + P/R numbers; no release without regression numbers.

### Phase 7: hosted evidence layer (closed repo)
- Only if design partners committed. Deliverables: upload of metadata (not source), history per application/owner, remediation list with owners, reassessment states (resolved, still open, verification pending; a failed scan never counts as fixed), exports for auditors, signed CBOM (sigstore/cosign), billing.
- Pricing hypothesis (untested): $5-30k/yr team tier; public tier page.
- Security: tenant isolation, audit log, minimal retention, no source.

### Phase 8: enterprise
- SSO, roles, audit trail, ServiceNow/ticketing, cloud key-service discovery (AWS/Azure/GCP), self-hosted collector for private networks. Built per paying-customer request only.

## 3. Cross-cutting
- **Testing:** unit (pure), fixtures per rule, golden-file output tests, schema validation tests, fuzz tree-sitter inputs and probe parsers, integration against local TLS/SSH servers (openssl s_server, OpenSSH), property tests for sort/determinism.
- **Quality bar (targets set after first corpus run):** zero panics on malformed input; scan speed measured on a mid-size repo; false-positive classes tracked in the repo.
- **Security of the tool:** `unsafe_code = "forbid"`, `cargo deny`/`cargo audit`, lockfile, pinned grammars, secret redaction, never print key bytes, signed releases.
- **Docs:** SPEC, ARCHITECTURE, DESIGN_DECISIONS updated per PR (docs-drift CI enforces).
- **Release:** SemVer, CHANGELOG, tags; breaking output changes bump a documented schema version.
- **Licensing:** Apache-2.0 core; hosted layer separate closed repo; dependency licences checked (all researched crates MIT/Apache).
- **Budget:** solo; Phases 1-5 about 12 weeks; hosted layer only after paid pilots.

## 4. Risk register
| Risk | Severity | Mitigation | Source |
|---|---|---|---|
| No paid buyer | high | Phase 0 gate; stop at free OSS | red team |
| Incumbent/platform absorption (Trivy already ships opt-in crypto inventory) | high | don't compete on containers; win on accuracy + source/endpoint + evidence | research |
| Detection accuracy / false positives | high | harness first, `unknown` over guesses, publish numbers | research |
| Regulatory slippage (FAR rule, M-26-15) | medium | policy as data; kill criterion | EO/OMB read |
| Algorithm risk (reported lattice result) | medium | algorithm-agnostic registry, hybrid-aware | CIRG |
| Solo bandwidth | high | strict phase scope; one language at a time | red team |
| Unverified regulatory/crypto facts | medium | [U] rules out of default pack until read from primary text | PQC-KNOWLEDGE §9 |
| Name/trademark ("Vantage" is common) | medium | registrar + trademark search before public launch | scaffold |

## 5. Next actions
1. Approve the Phase 1 plan (`.agent/plans/finding-model.md`) and start branch `feature/finding-model`.
2. Start Phase 0 interviews this week.
3. Close research backlog items 1-3 (PQC-KNOWLEDGE §9) before Phase 4.
