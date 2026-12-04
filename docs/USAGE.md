# Usage reference

Details for the commands summarised in the README.

## Baselines, gating and suppressions

```sh
vantage scan . --baseline-write vantage-baseline.json     # once, on the main branch
vantage scan . --baseline vantage-baseline.json --fail-on vulnerable   # on every PR
```

Only findings that are new since the baseline are reported. Identity ignores file and line, so
moving or reformatting code does not make old findings new. Exit codes: 0 ok, 1 error,
3 incomplete scan, 4 new findings matched `--fail-on` (`vulnerable`, `weak` or `any`).
`weak` is broken or disallowed today regardless of quantum computers: MD5, SHA-1, DES, RC4, RSA, DH or DSA with a known key below 2048 bits, EC curves below 224 bits. An unknown size is never counted as weak.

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

## Policy file

`.vantage.toml` at the scan root can carry your own rules next to the suppressions:

```toml
[policy]
fail_on = "weak"          # default gate: vulnerable | weak | any (the --fail-on flag wins; needs a baseline)
min_key_bits = 3072       # raise the RSA/DH/DSA floor above NIST's 2048
deny = ["sha1", "3des"]   # algorithms this repository forbids outright
```

Denied algorithms and keys below the floor count as `weak`: SARIF level `error`, `classically_weak` in
JSON, and `--fail-on weak`. An unknown key size is never treated as below the floor. A bad value is an
error, not ignored. There is deliberately no built-in CNSA 2.0 profile: its dates apply to product
categories, which a code finding cannot be mapped to, and NSA's own page could not be fetched
automatically; set your organisation's floors here instead.

## Probing live endpoints

```sh
vantage probe example.com ssh://git.example.com smtp://mail.example.com --format sarif
```

Targets are `host[:port]`, `tls://`, `ssh://`, `smtp://` or `imap://` (default ports 443, 22, 587
and 143; SMTP and IMAP are upgraded with STARTTLS first). For TLS it reports:

- the protocol versions, and which key-exchange groups the server accepts, including the
  post-quantum hybrids (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`) and the
  draft pure ML-KEM groups;
- which TLS 1.2 cipher suites it accepts;
- the certificate chain it sends: public-key algorithm and size or curve, signature algorithm,
  and a separate finding when a SHA-1 or MD5 signature is used.

For SSH it reads the server's key-exchange, host-key and legacy cipher lists. Baselines,
`--fail-on`, suppressions and all output formats work as for `scan`.

Only probe hosts you are authorized to test. There are no ranges or port scans (at most 64
explicit targets), connections are sequential with a pause (`--delay-ms`) and one overall deadline
per connection (`--timeout-ms`), and no application data is sent. `--allow-file FILE` lists the
hosts a run may touch (`host`, `host:port`, `*.domain`, `#` comments); any other target stops the
run before a connection is made.

Limits, stated plainly:
- A server lists what it supports, not what a particular client would negotiate. For TLS 1.2 the probe
  does measure whether the server or the client decides between acceptable suites (stderr note, and the
  server's first choice); it does not do this for TLS 1.3 groups or SSH.
- The certificate is read with a client that offers classical key-exchange groups only. A server
  that accepts only post-quantum key exchange yields no certificate; the run says so in `notes`.
  Servers that require a client certificate, and endpoints that speak only TLS 1.0 or 1.1, are
  reported the same way.
- Certificates are not validated (an inventory must see expired, self-signed and weak ones).
  RSASSA-PSS signatures are reported as RSA without decoding their hash, so a SHA-1 PSS
  signature is not flagged.
- A mail server is probed over roughly 35 short connections (STARTTLS is repeated for each); a
  server that rate-limits mid-run keeps what was learned and the run says it may be incomplete.
- IKEv2 (UDP), other STARTTLS protocols and ports are not covered.
