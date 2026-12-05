<h1 align="center">Vantage</h1>

<p align="center">
  Find the cryptography a quantum computer could break, in your code and on your servers, and track the fix.
</p>

<p align="center">
  <a href="https://github.com/damndeepesh/vantage/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/damndeepesh/vantage/actions/workflows/ci.yml/badge.svg"></a>
  <a href="LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-blue.svg"></a>
  <img alt="MSRV 1.88" src="https://img.shields.io/badge/rustc-1.88%2B-orange.svg">
</p>

Vantage is a command-line tool that builds a **cryptographic inventory**: which algorithms, key sizes and
curves your source code and live endpoints use, and which of them are vulnerable to a future quantum
computer or already weak today. It writes **JSON**, **SARIF 2.1.0** (GitHub code scanning) and a
**CycloneDX 1.6 CBOM**.

It reports only what it can resolve. A key size it cannot determine is `unknown`, never a guess, and its
accuracy is measured and published rather than claimed.

## Why

- Post-quantum migration deadlines are set (NIST IR 8547 deprecates RSA, ECDSA, ECDH and DH by 2030 and
  disallows them by 2035), but most teams have no inventory to plan from.
- General code scanners do not recognise post-quantum algorithms or hybrid key exchange, and rarely publish
  how often they are wrong.
- Vantage is built to run in CI: baselines, a PR gate, suppressions that need a reason, and machine-readable
  output.

## Install

```sh
cargo install vantage-crypto          # installs the `vantage` binary
```

Or build from source (Rust 1.88+):

```sh
git clone https://github.com/damndeepesh/vantage && cd vantage
make build && ./target/release/vantage --help
```

## Quickstart

```sh
vantage scan .                         # JSON to stdout
vantage scan . --format sarif > vantage.sarif
vantage scan . --format cbom  > cbom.json
vantage probe example.com ssh://git.example.com --format sarif
```

Exit codes: `0` ok, `1` error, `2` usage, `3` incomplete scan (some files skipped; see `issues`),
`4` new findings matched `--fail-on`.

## What it finds

| Source | Coverage | Measured accuracy |
| --- | --- | --- |
| **Go** | `crypto/*`, `x/crypto` (incl. ssh), go-jose, golang-jwt, age, nkeys, nacl/box, ML-KEM / ML-DSA, TLS cipher suites and curves, whole-literal SSH/JOSE names | 0 false positives; 82.1% in-scope recall on 5 repositories it had never seen (45.1% counting known gaps) |
| **Python** (experimental) | `cryptography`, PyCryptodome, `hashlib`, `paramiko`, PyJWT | 0 false positives; **17.5% in-scope recall** on 4 repositories, so treat it as a partial inventory |
| **Key and certificate files** | PEM and DER certificates, certificate requests, public and private keys (OpenSSL and OpenSSH formats), DH parameters, `authorized_keys`/`known_hosts` lines: algorithm, key size or curve, signature hash. Metadata only; key bytes are never stored or printed | tested against openssl and ssh-keygen output; PKCS#12/JKS keystores are not read (binary, password protected) |
| **Config files** | nginx, Apache, OpenSSH (`sshd_config`, `ssh_config`) and `openssl.cnf`: protocol versions (SSLv2/SSLv3/TLS 1.0/1.1), cipher suites, key-exchange groups (incl. ML-KEM hybrids), SSH algorithm lists, default key size and hash | blind-labelled on 45 real files: 0 false positives, 0 misses, **but tuned on that sample** (untuned figure not yet measured). Terraform and Kubernetes are not covered |
| **TLS** | protocol versions, key-exchange groups incl. `X25519MLKEM768`, TLS 1.2 suites and server/client cipher preference, certificate chain | tested against real rustls servers |
| **SSH** | key-exchange, host-key and legacy cipher lists | unit and loopback tests |
| **SMTP / IMAP** | the same as TLS, after STARTTLS | loopback tests |

Method, repositories and every ruling are in [`bench/README.md`](bench/README.md); what is not covered is in
[`docs/COVERAGE.md`](docs/COVERAGE.md).

## Use it in CI

```sh
vantage scan . --baseline-write vantage-baseline.json                    # once, on main
vantage scan . --baseline vantage-baseline.json --fail-on vulnerable     # on every PR
```

Only findings that are new since the baseline are reported, and moving or reformatting code does not make
old findings new. Suppress with a reason (and optional expiry) in code or in `.vantage.toml`:

```go
// vantage:ignore go.rsa.GenerateKey reason="legacy HSM, ticket 42" expires=2027-03-01
```

Your own rules live in the same file (`[policy]`: `fail_on`, `min_key_bits`, `deny`). See
[`docs/USAGE.md`](docs/USAGE.md).

### GitHub Action

```yaml
permissions: {contents: read, security-events: write}
steps:
  - uses: actions/checkout@v7
  - uses: damndeepesh/vantage@v0.1.0   # pin a full commit SHA in production
    with:
      version: v0.1.0                  # exact release tag, never "latest"
      baseline: vantage-baseline.json
      fail-on: vulnerable
```

It downloads that release, verifies its SHA-256 (and build attestation when `gh` is present), scans,
uploads SARIF to code scanning and fails the job on new findings.

## Probing live endpoints

```sh
vantage probe example.com ssh://git.example.com smtp://mail.example.com
```

Only probe hosts you are authorised to test. There are no ranges or port scans, at most 64 explicit targets,
sequential connections with a pause, one deadline per connection, and no application data sent.
`--allow-file` restricts a run to listed hosts. A probe reports what a **server supports**, not what your
client would negotiate. Full details and limits: [`docs/USAGE.md`](docs/USAGE.md).

## Use from AI agents (MCP)

```sh
claude mcp add vantage -- vantage mcp --root .
```

`vantage mcp` serves the same engine over the Model Context Protocol (stdio), so an agent gets
deterministic findings instead of guessing from source. Scans cannot leave `--root`, results are capped,
and the probe tool exists only with an allow-list. A ready skill is in
[`integrations/agent-skill/SKILL.md`](integrations/agent-skill/SKILL.md).

## Known limits

- Config scanning reports what is written, not the effective setting: defaults a missing directive falls back
  to, `include`d files and cipher aliases (`HIGH`) are not resolved, and the tool says so in `notes`.
- Deprecated protocol versions (TLS 1.0/1.1, SSLv2/SSLv3) now count as `weak` for `--fail-on weak`.
- Python recall is low (above). Go recall is 53.3% overall on repositories it was tuned on.
- Third-party libraries are covered only where a rule exists. Algorithm names in strings are matched only
  when the whole literal is an exact SSH or JOSE name, at low confidence.
- IKEv2/IPsec endpoints are not probed.
- No built-in CNSA 2.0 profile; set your own floors in the policy file.
- Vantage never claims code is "quantum-safe". It produces an inventory and evidence.

## Documentation

[Usage](docs/USAGE.md) · [Architecture](ARCHITECTURE.md) · [Coverage](docs/COVERAGE.md) ·
[Benchmarks](bench/README.md) · [Design decisions](DESIGN_DECISIONS.md) · [Security policy](SECURITY.md) ·
[Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md)

## License

Apache-2.0. See [LICENSE](LICENSE).
