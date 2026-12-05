# Design Decisions

Append-only. To change one, add a new entry that says "Supersedes D-NNN".

## D-000 Market thesis (2026-12-04)
- Context: PQC key exchange is free by default; Trivy added opt-in crypto inventory (PR merged 2026-09-29); IBM/PQCA tools have open accuracy gaps; no scanner publishes accuracy.
- Decision: build an open, accurate source+endpoint scanner, with evidence/diff as the paid layer.
- Why: see ~/Documents/founder-reports/pqc-wedge-founder-2026-12-04.md (49/100, validate with buyers first).
- Rejected: generic PQC platform, HSM/QRNG, TLS proxy, container scanning.

## D-001 Rust (2026-12-04)
- Context: single-binary CLI that parses source and probes TLS.
- Decision: Rust 2024, tree-sitter for parsing, hand-rolled ClientHello for probing.
- Why: static binary, memory-safe, tree-sitter bindings, crates verified current and permissive; rustls PQ needs aws-lc-rs (C toolchain).
- Rejected: Go (weaker parsing story for this), Python (distribution).

## D-002 Apache-2.0, open-core (2026-12-04)
- Context: adoption and patent grant; hosted evidence layer is the paid part.
- Decision: Apache-2.0 core; hosted layer in a separate closed repo.
- Why: patents + business adoption; AGPL would hurt CI adoption.
- Rejected: MIT, AGPL-3.0.

## D-003 Name: Vantage (2026-12-04)
- Context: plain "vantage" is taken on crates.io; compound names checked 2026-12-04.
- Decision: product Vantage, crate `vantage-crypto`, binary `vantage`, domain vantagecrypto.dev (unregistered per DNS, confirm at a registrar).
- Why: clear, no "quantum-safe" claim. Trademark search not done.
- Rejected: ciphermap, meridian (user choice).

## D-004 Finding model and fingerprint (2026-12-04)
- Context: detectors, writers and policy build against one contract; baselines and SARIF need a stable identity.
- Decision: `Param<T>` (Known/Unknown, no Default); no source snippet stored, only `evidence_hash`; fingerprint = SHA-256(rule_id, algorithm, symbol, evidence_hash), length-prefixed, first 16 bytes hex, excluding path and line; advice and exposure live in policy, not on the finding. New dependency `sha2` (RustCrypto, MIT/Apache) for a stable hash across Rust versions.
- Why: enforces "never guess a parameter" in the type; survives renames and line churn; keeps source off the finding.
- Rejected: `std` DefaultHasher (not stable across releases), including the path (breaks on rename), storing snippets (leaks source).

## D-005 Go is the first scanned language (2026-12-04)
- Context: need one language to reach measured accuracy before breadth. Implementation language stays Rust (D-001).
- Decision: first detector targets Go source via tree-sitter-go.
- Why: small stdlib-centred crypto surface so parameters mostly resolve; sonar-cryptography misses unbound Go calls; tree-sitter-go is current (0.25.0) while the Java grammar is stale; catalogue coverage is best for Go; infrastructure and cloud tooling is Go-heavy.
- Rejected: Python (large surface, more gaps), Java (stale grammar, BouncyCastle and JEP gaps). Revisit if early buyers are mostly Java shops; the model, writers and harness are language-independent.

## D-006 Registry as data; exposure rules (2026-12-04)
- Context: classification must be auditable and updatable without code changes.
- Decision: `data/algorithms.json` (schema_version 1) embedded in the binary; each family carries exposure, classical weakness, NIST quantum level, optional IR 8547 transition years and a basis with an evidence tag (primary, lane, derived, unverified). Policy derives exposure from it.
- Rules: Shor-vulnerable families (RSA, ECDSA, EdDSA, ECDH, X25519, DH, DSA) are `vulnerable`; symmetric and hash primitives with >=128-bit classical strength (AES, ChaCha20, SHA-2, SHA-3, HMAC) are `resistant`, per IR 8547 section 4.1.3; MD5 and SHA-1 are `classically_weak` with unknown quantum exposure; ML-KEM, ML-DSA, SLH-DSA are `resistant`; a hybrid is `resistant` only if a post-quantum component is named; unmodelled algorithms claim nothing. The `weakened` exposure was removed: no primary source supports a Grover-based rule.
- Why: IR 8547 is the primary source; avoids noisy AES-128/SHA-256 flags.
- Rejected: hardcoding rules in Rust; flagging AES-128 as weakened.
- Known limits: DSA has no transition date (not in IR 8547); X25519 is derived; MD5 has no captured primary source; SLH-DSA OIDs beyond SHA2-128s are not yet verified and stay null.

## D-007 Scan pipeline, exit codes, dependencies (2026-12-04)
- Context: a runnable `vantage scan` is needed before any detector exists.
- Decision: `walk` (ignore crate: .gitignore honoured without a git repo, `.git` skipped, symlinks not followed, sorted, 1 MiB per-file limit) feeds a `Detector` trait; the scan engine applies policy, sorts findings, and records every file it could not scan as an issue. Exit codes: 0 complete, 1 failure, 3 partial (some wanted files skipped), 2 is clap's usage error. JSON output carries `schema_version`, `complete`, `files_scanned`, `issues`, and per finding a fingerprint, NIST level, `classically_weak` and transition years.
- Why: partial scans must never look complete; detectors stay independent of output and of each other.
- Dependencies: `ignore` (gitignore semantics; hand-rolling them is error-prone), `serde_json` (output and registry), dev-only `tempfile`. All MIT/Apache.
- Rejected: walkdir plus a hand-written ignore parser; panicking on unreadable files; exit 0 on partial scans.
- Not yet: per-file detector timeouts, binary-file sniffing, `--fail-on`.

## D-008 Go detector (2026-12-04)
- Context: first language detector (D-005).
- Decision: tree-sitter-go parses each file; imports are resolved to import paths (aliases honoured, dot and blank imports ignored); every `pkg.Func` selector is matched against a rule table (`src/detectors/go_rules.rs`) built from pkg.go.dev listings read 2026-12-04. Key size is read from integer literals and file-level constants, curve from `elliptic.PXXX()` or the identifier, DSA modulus from `dsa.LxxxNyyy`; anything else stays `unknown`. Calls are High confidence, bare references (TLS group constants) Medium, test files and testdata Low. `vendor/` is skipped. Syntax errors add a warning, which makes the scan partial. Evidence hash is over whitespace-stripped call text, so line moves keep the fingerprint.
- Added families `des`, `3des`, `rc4` (evidence `derived`/`unverified`, classically weak only).
- Dependencies: `tree-sitter`, `tree-sitter-go` (MIT).
- Not yet: constant propagation through local variables, `sha256`/`sha512`/`sha3`/`hmac`/`x509`/`x/crypto` rules (identifiers still [U]), accuracy corpus.

## D-009 jsonschema as a dev-dependency; schemas vendored for tests (2026-12-04)
- Context: SPEC requires CBOM and SARIF output to validate against the official schemas, and tests must run offline.
- Decision: dev-dependency `jsonschema`; CycloneDX 1.6 and SARIF 2.1.0 schemas vendored in `tests/schemas/` (source and date in its README); a retriever resolves CycloneDX sibling `$ref`s from disk.
- Why: validation in CI without network or a Java/Node tool (cyclonedx-cli). Not shipped in the binary.
- `default-features = false`: the HTTP resolver stack is not needed (offline retriever); it cut Cargo.lock from 236 to 124 packages (75 before the dev-dependency).

## D-010 CBOM component model (2026-12-04)
- Decision: one `cryptographic-asset` component per distinct (algorithm, primitive, function, parameter set or key bits, curve, mode, NIST level); each finding is an `evidence.occurrences` entry. `bom-ref` is a hash of that key.
- Output has no `serialNumber` or `metadata.timestamp`, to keep it deterministic (SPEC invariant).
- Omitted rather than guessed: unknown parameters, and `cryptoFunctions` when the usage does not say sign vs verify or encrypt vs decrypt.
- CycloneDX has no key-size or exposure field: key bits go in `parameterSetIdentifier`, exposure and policy years in `vantage:*` properties.

## D-011 Accuracy harness matching and shadowing (2026-12-04)
- Decision: a finding matches a label on (path, line, rule id), as a multiset. Parameters are scored correct/unknown/wrong separately; `wrong` fails the gate, `unknown` does not (spec: never guess).
- Labels are inline `// want:` comments next to the code; a malformed label is an error, never skipped. The harness lives in the library (`src/bench`) so its logic is unit-tested by default; the shipped CLI does not use it.
- Go shadowing is scope-aware: a binding hides the import only if it is a parameter of an enclosing function, an earlier statement of an enclosing block, or an enclosing `if`/`for`/`switch` header. A first, function-wide version hid real uses (`sha1 := sha1.New()`, a later `md5 :=` elsewhere in the function): found when a code review predicted it and four hidden findings appeared in the corpus.

## D-012 Real-repo benchmark: split, gate and honesty rules (2026-12-04)
- Decision: 12 pinned repos, 8 `dev` / 4 `test` chosen and split before any output was seen; rules are meant to be tuned on `dev` only (not fully kept: the ML-DSA audit read all 12, so `test` is not a clean held-out set). Labels are JSON next to the harness; no third-party code is committed.
- Gate: no new false positive, lost true positive or wrong parameter versus `bench/baseline.json`; precision >= 90% always. An unlabelled finding, an `unreviewed` label or an unaccepted skipped file fails the run instead of being scored.
- Recall is reported against declared scope only; `docs/COVERAGE.md` publishes what is out of scope. 100% recall on this corpus is not a coverage claim: the `missed` labels came from an API audit of the same repos.
- Go parse errors (grammar lag) are counted per repo, not failed on: a cross-check showed no covered use lost in affected files.

## D-013 Blind labels, `known_gap` ruling, two recall numbers

Decision: report in-scope recall and overall recall (including documented gaps) separately, and
score blind labels only after every disagreement has a ruling. Why: seeded labels are circular;
the first blind run showed 100% in-scope recall next to 24.3% overall, and a single number would
have hidden one or the other. Matching is maximum bipartite, not greedy, so a nearby use cannot
steal a finding. Consequence: gap rules (TLS cipher suites, curve constants, JOSE) must be added
and then re-measured on fresh repos, because these files stop being a holdout.

Update 2026-12-04: after the `crypto/tls` cipher-suite rules, overall recall on the same sample is 35.4% (152 agreed, 277 known gaps). Remaining gaps: curve and JOSE constants, algorithm-name strings, type assertions, aliased wrappers.

## D-014 Curve values are reported as ECDSA, only when not a call argument

`elliptic.P256()` names a curve, not an algorithm: ECDSA and ECDH both use it. It is reported as
`ecdsa` (usage `other`, curve known) because both share one quantum exposure and one replacement
path, and the labellers split between the two for the same reason. A curve passed straight into a
call is skipped, since the callee's rule already reads it; reporting it too would double count.
Cost: an ECDH-only use is labelled `ecdsa` in the output. Bare type mentions
(`*rsa.PrivateKey` in a type switch) stay uncovered on purpose: a type is not a use.

## D-015 Baseline identity, suppressions, `--fail-on` (2026-12-04)

- Baseline entries are fingerprint + ordinal among identical fingerprints, taken in the scan's
  deterministic order. Path and line are stored for humans only, so line churn and file moves are
  not "new". Cost: two identical uses in different files are interchangeable; removing one reports
  the later one as fixed.
- The baseline records every finding, suppressed or not, so an expiring suppression surfaces as
  new instead of silently passing.
- Suppression comments are read from the parser's comment nodes, never by regex over source, so a
  marker inside a string suppresses nothing. A directive without a reason is an invalid-file
  warning, which makes the scan partial (exit 3): a typo must not quietly fail open.
- Suppressed findings are kept and marked (JSON `suppression`, SARIF `suppressions`); the CBOM
  omits them because it lists what is in use. `--fail-on` ignores suppressed findings.
- `.vantage.toml` uses the `toml` crate (parse + serde only, no default features), the Rust
  convention and easier for people to review than JSON. Unknown keys are rejected.
- Exit 4 is new; 0, 1, 2, 3 are unchanged. `--fail-on` requires `--baseline`.
- Not yet: Java/Python comment syntax, glob paths in `.vantage.toml`, a PR comment.

## D-016 Endpoint probe: hand-built hellos, no TLS library for enumeration (2026-12-04)

- Group, version and suite support are found with small hand-built ClientHellos (`probe/wire.rs`):
  one question per connection, first server record only. Group support uses HelloRetryRequest
  (RFC 8446 4.1.1) with an empty key share, so no valid public key is needed and the probe cannot
  complete a handshake. No TLS dependency, nothing parsed beyond ServerHello/alert, fuzz-style
  truncation tests on the parser.
- SSH reads the server's plaintext KEXINIT after our banner; nothing is negotiated.
- Findings sit at `tls://host:port` / `ssh://host:port`, line 1, with `symbol = host:port` so the
  fingerprint (which ignores path) still separates two hosts. They flow through the same
  baseline, suppression and writers as source findings.
- Every exchange has one overall deadline: the read timeout is reset to the time left before each
  read, so a server dripping bytes cannot hold a probe open (found by the automated security
  review, regression-tested).
- Safety limits: explicit targets only, at most 64, sequential, default 100 ms pause, 5 s timeout,
  no port ranges. An unreachable target is an issue (exit 3), never a silent skip.
- `sntrup761x25519` is classified as having a post-quantum component (OpenSSH 9 default) though it
  is not a NIST standard. Pure ML-KEM TLS groups (0x0200-0x0202) are still a draft.
- Observed 2026-12-04 on public hosts: cloudflare.com offers `X25519MLKEM768`; github.com SSH
  offers `mlkem768x25519-sha256` and `sntrup761x25519-sha512`.
- Certificates, STARTTLS and the allow-list: see D-017. Still not covered: IKEv2.

## D-017 Certificates via rustls, STARTTLS, allow-list (2026-12-04)

- TLS 1.3 encrypts the Certificate message, so certificates come from a real handshake with
  `rustls` (ring provider, TLS 1.2/1.3) and are parsed with `x509-parser`. Both are dependencies
  of the library; enumeration still uses hand-built hellos (D-016).
- The verifier accepts any chain and any handshake signature on purpose: this tool inventories
  what a server presents, including expired, self-signed and weak certificates. It makes no trust
  decision and the docs say so.
- ring's default provider is flagged by rustls as lacking post-quantum groups. A certificate read
  needs only a completed handshake, which classical groups give; the deprecation is allowed with
  a comment, and a PQ-only server is reported as "certificate not collected", not hidden. Moving
  to aws-lc-rs would add a C toolchain requirement for little gain here.
- Each certificate in the chain yields `tls.cert.public_key` (RSA size, EC curve, Ed25519, ML-DSA
  set, DSA), `tls.cert.signature`, and `tls.cert.signature_hash` when the hash is SHA-1 or MD5.
  The symbol is `host:port#leaf` or `#chain[N]` so identical certificates on two hosts stay
  distinct in a baseline. An unparsable certificate or unmodelled algorithm is a note.
- A certificate that could not be collected from an otherwise answering server is a note, not an
  issue: servers that demand client certificates would otherwise make every run partial forever.
- STARTTLS for SMTP and IMAP runs before each probe connection and before the certificate
  handshake, with the same deadline and a 2 KiB, 64-line bound. A server that does not offer it
  is an unreachable target (exit 3).
- `--allow-file`: entries `host`, `host:port`, `[v6]:port`, `*.domain` (any subdomain, never the
  apex). All targets are checked before the first connection.
- Tested against a real TLS implementation (rustls on loopback) for versions, groups, suites and
  certificates of four key types, plus SMTP STARTTLS, and by hand against cloudflare.com and
  github.com on 2026-12-04.
- The handshake socket is wrapped so every read inside `complete_io` is bounded by the one overall deadline (found by the automated security review; regression-tested with a drip-feeding server).
- Review fixes (2026-12-04): the deadline now starts after the TCP connect (a slow connect no
  longer makes a healthy server look silent); every resolved address, up to four, is tried with an
  equal share of the timeout; writes are deadline-bound like reads; a failed connection after the
  first answered counts as "not offered" and is reported, instead of discarding the result (matters
  for rate-limited mail servers); the SMTP STARTTLS keyword and reply codes are matched strictly;
  `[::1]443` is rejected instead of silently dropping the port. RSASSA-PSS hashes are a documented gap.

## D-018 GitHub Action and release pipeline (2026-12-04)

- Composite action (`action.yml`) over a Docker or JS action: no runtime to maintain, the logic is two
  shellchecked scripts (`scripts/action-install.sh`, `action-run.sh`) that take inputs from the
  environment, never interpolated into a shell.
- `version` must be an exact tag and the tarball's SHA-256 is verified: a CI gate that changes under
  people's feet, or runs an unverified binary, is worse than none.
- Every third-party action in our workflows is pinned to a commit SHA. Releases build four targets
  on tags, publish checksums, and attach build provenance (`attest-build-provenance`).
- CI gained `cargo deny` + `cargo audit`. First run found RUSTSEC-2026-0009 in `time` (via the
  certificate parser, not reachable for us, but free to fix): lockfile bumped, MSRV raised 1.85 -> 1.88
  because the patched `time` needs it.
- Not verified: a real release, provenance verification, and SARIF upload on GitHub (needs a remote).

## D-019 MCP server as a thin wrapper (2026-12-04)

- Why: agent skills commoditize "find crypto in code" but cannot give deterministic, baseline-able,
  evidence-backed output. The MCP server hands agents that engine; it adds no analysis of its own.
- Hand-rolled JSON-RPC over stdio (initialize, ping, tools/list, tools/call; versions 2024-11-05 to
  2025-06-18) rather than an SDK dependency: the surface is four methods, the dependency would
  dwarf it. Tools run the CLI in-process, so suppressions, baselines and exit codes cannot drift.
- Because the caller is a model: scans are confined to `--root` (canonicalized, so `..` and symlinks
  are refused); `vantage_probe` is absent unless `--allow-file` is given, and probe targets that look
  like flags are refused; findings are capped at 200 with totals; requests over 1 MiB end the session.
- Exit codes 0, 3 and 4 return a report with `exit_code`; any other is a tool error.
- Not done: MCP resources/prompts, HTTP transport, auth (stdio only, runs as the user).

## D-020 Weakness is parameter-aware; `--fail-on weak` (2026-12-04)

- "Policy pack v1" is kept to what a gate needs and what is defensible: the registry already carries
  NIST IR 8547 dates; `policy::is_weak` adds known-parameter floors from SP 800-131A Rev. 2 (RSA, DH,
  DSA modulus < 2048) and SP 800-186 (curves < 224 bits). Unknown parameters are never weak.
- It drives SARIF level `error`, the JSON `classically_weak` flag, the CBOM property and the new
  `--fail-on weak`, so one definition is used everywhere.
- Not done: user-defined policy files, CNSA 2.0 dates (source unreadable by automated fetch, so
  excluded rather than guessed). Add them when a buyer asks for a named profile.

## D-021 Fresh-repository measurement and the coverage fixes it drove (2026-12-04)

- Measured on five repositories never used before, with the sample committed before labelling and the
  detector frozen: 0 false positives, 82.1% in-scope and 45.1% overall recall (bench/README). That is
  the number to quote; everything after is tuned on those repositories.
- Fixed what it found: hash constants, ML-DSA constants, x/crypto/ssh constants, JOSE/JWT constants and
  a real import-name bug for `/vN` module paths. Package aliases for libraries that ship under several
  import paths are normalized in one place (`canonical_package`).
- Deliberately not covered: other third-party libraries and string-literal names. Each would be a new
  rule per library with a precision risk and no demand evidence; revisit after buyer interviews.

## D-022 Python detector, and IKEv2 not shipped (2026-12-04)

- Python is the second language because it is where most enterprise crypto (`cryptography`, PyCryptodome,
  `hashlib`, `paramiko`, PyJWT) lives. It reuses the detector interface, the finding model, suppression
  (the comment parser now also accepts `#`), baselines and every writer unchanged. Imports resolve to
  fully qualified names; a name rebound in the enclosing function is not the import; arguments passed as
  `*args` or variables stay `unknown`.
- Labelled **experimental**: it has unit tests, CLI tests and a hand check on three real projects, but no
  labelled accuracy corpus. Do not quote precision or recall for it until one exists.
- Not covered yet: key loading (`load_pem_private_key`: the algorithm is only known at runtime), `ssl`
  protocol constants, `OpenSSL` bindings, and method calls on values.
- IKEv2 was **not** built. It is UDP, needs a hand-built IKE_SA_INIT exchange, and there is no responder
  on this machine (no strongSwan, no container runtime) to verify the encoding against; the TLS probe only
  became trustworthy once a real rustls server exercised it. Shipping unverified wire code is worse than
  a documented gap. Revisit when a strongSwan instance is available for a test.

## D-023 Policy file, and no built-in CNSA 2.0 profile (2026-12-04)

- `[policy]` in `.vantage.toml`: `fail_on` (default gate), `min_key_bits` (floor for RSA/DH/DSA),
  `deny` (algorithm names). They set `Finding.policy_weak`, which is neither serialized nor part of the
  fingerprint, so baselines stay stable when a policy changes; `is_weak` ORs it in, so SARIF, JSON,
  CBOM and the gate all agree.
- CNSA 2.0 dates (checked 2026-12-04 via secondary sources only: vendor blogs agree on 2025-2033 by product
  category) are per product category, not per algorithm; a code finding does not know its category, so a
  built-in profile would be a guess. The policy file lets an organisation encode its own dates instead.

## D-024 String-literal algorithm names (2026-12-04)

- Only whole literals that are exactly an SSH wire name or a JOSE algorithm name, with no whitespace and at
  most 64 bytes. Reusing the probe's `classify_host_key`/`classify_kex` keeps one table, but both strip text
  after `@`, which made a pasted `authorized_keys` line match; the guard above fixes that and a synthetic
  case pins it. Low confidence by construction.
- The Go accuracy benchmarks now run the Go detector only (`detectors::go_only`): a second language must not
  appear in a Go corpus as unlabelled findings.

## D-025 TLS 1.2 cipher preference (2026-12-04)

- With two or more accepted TLS 1.2 suites, the probe offers them in forward and reverse order: the same
  pick twice means the server chooses (and that pick is its top); picks that follow the client's order
  mean the client does; anything else says nothing. Two extra connections per target. Verified against a
  real rustls server both ways (`ignore_client_order`). Reported as a note, not a finding.

## D-026 Key and certificate files (2026-12-05)

- A `certfile` detector reads PEM and DER material found in a scanned tree and reuses the probe's
  certificate code (`probe::cert`), so a certificate in a repo and one on a server produce the same
  parameters; rule ids are `file.*` instead of `tls.*`.
- Metadata only: key bytes are parsed in memory for a size or curve and dropped. An encrypted PKCS#8 key
  has nothing readable, so it is a note, not a finding and not a scan failure. OpenSSH keys keep their
  public blob in clear, so a locked key's algorithm is still known. Explicit EC parameters give `unknown`.
- PKCS#12 and JKS are not read: binary and nearly always password protected. Said so in the README rather
  than guessed at.
- `Detector::detect_bytes` lets a detector read non-UTF-8 files (DER) without every such file becoming a
  scan issue. `Detection.notes` carries things worth saying that are not failures.
- The walker no longer honours the scanner machine's global git ignore: results must not depend on whose
  laptop runs the scan (found when a `*.key` global ignore hid every key file).
- Competitor note: cbomkit-theia (IBM/PQCA, Go, Apache-2.0) already scans certificates, so this is parity
  plus SARIF and one binary, not a lead. The config scanner is the differentiator.

## D-027 Config-file scanning (2026-12-05)

- A `config` detector reads nginx, Apache, OpenSSH and `openssl.cnf`. It reuses the probe's vocabulary
  (`tls.version.*`, `tls.group.*`, `tls.suite.*`, `ssh.kex.*`) so a setting in a file and the same thing
  seen on a live server are the same finding and share baselines and gates.
- Reports what is written, not what is effective. A missing directive's default depends on the build, so
  nothing is invented; `-name` removals and `!`/`-` cipher exclusions are not uses; `HIGH`-style aliases,
  `SSLProtocol all` and SSH wildcards are *notes*, not guesses.
- A `*ssl*.conf`/`*tls*.conf` snippet or one under `tls/`, `snippets/`, `conf.d/` runs both nginx and
  Apache directive sets: they never collide (`ssl_*` vs `SSL*`), and server type is often unknowable.
- Found on real files: a single-file scan lost its directory so `httpd-ssl.conf` was not recognised
  (name match added); `DHE-DSS` suites missed the DSA signature; SSLv2/SSLv3 produced no finding.
- Deprecated protocol versions now count as `weak` (RFC 8996: TLS 1.0/1.1; RFC 7568: SSLv3; RFC 6176:
  SSLv2). This also fixes the live probe, whose TLS 1.0/1.1 findings were never weak before.
- Not done: Terraform, Kubernetes, `include` resolution, Ed448/X448 (needs a sourced registry entry).
- Evidence so far is review by eye on h5bp, certbot, OpenSSH and OpenSSL configs plus synthetic tests; no
  blind-labelled accuracy number exists yet, and the README says so.

## D-028 Config benchmark and what it changed (2026-12-05)

- Config scanning is measured the same way as Go and Python: frozen sample, blind labellers, scorer with
  rulings. The first run (519 disagreements) was mostly my detector's gaps, fixed in D-027's detector:
  every `.conf` and `.cnf` is a candidate (directive names are specific, non-UTF-8 files are ignored not
  failed), `MaxProtocol`, signature-algorithm lists, alias combinations, `@SECLEVEL`, `.tmpl`.
- Cipher aliases that name an algorithm (`aECDSA`, `kRSA`, `EECDH+aRSA`) are findings (Medium confidence,
  rule `tls.alias.*`); aliases that name none (`HIGH`, `AESGCM`) stay a note. The labeller rubric said
  otherwise; the rubric was wrong and is recorded as such in the benchmark README.
- `SSLProtocol all -SSLv2` stays a note: the effective set depends on the build and version.
- A `.conf` that is not valid UTF-8 is decoded lossily and scanned, not skipped: skipping would drop real
  settings silently (found by the security review). Directives are ASCII, so nothing is lost.

