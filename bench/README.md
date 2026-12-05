# Accuracy benchmark

Measures what the Go detector reports against hand-written labels.

## Synthetic corpus (`bench/synthetic/go/`)

Small Go files written to exercise one behaviour each. A label is an inline comment:

    rsa.GenerateKey(rand.Reader, 2048) // want: go.rsa.GenerateKey key_bits=2048

- A trailing `want:` labels its own line; a comment-only `want:` line labels the next code line.
- `;` separates several expectations on one line.
- Parameters: `key_bits`, `curve`, `mode`, `parameter_set`. `unknown` asserts the detector must NOT resolve it.
- A line with no `want:` is a negative: any finding there is a false positive.
- A malformed label fails the run; it is never skipped.

Matching is by (file, line, rule id). `make check` requires zero false positives, zero misses and zero wrong parameters. `make bench` prints the report.

Negative cases cover comments, strings, look-alike packages, dot and blank imports, shadowed imports, methods named like crypto functions, and vendored code.

## Rules of the road

- Label what a perfect detector would report, before looking at what vantage reports.
- A real bug found here is fixed in the detector, with a unit test, not by relaxing the label.
- A wrong parameter is worse than an unknown one (it is a guess); the report counts them separately.

## Real-repository corpus (`bench/corpus.json`, `bench/labels/`)

12 Go infrastructure and security repositories pinned to commit SHAs (8 `dev`, 4 `test`); code is
fetched by `scripts/bench-fetch.sh` into the gitignored `bench/.cache/` and never committed.
Rules are meant to be tuned on `dev` only. That was not fully kept: the ML-DSA gap was found by an API audit that covered all 12 repositories, `test` included, so the `test` split is **not** a clean held-out set for those rules. A fresh set of untouched repositories is needed before quoting generalisation numbers.

- `make bench-corpus`: fetch, score against the labels, fail on any regression versus `bench/baseline.json`.
- `make bench-results`: after an intentional change, rewrite `bench/RESULTS.md` and the baseline.
- `cargo run --example accuracy -- --worksheet <repo>`: write a skeleton label file with every
  finding `unreviewed`; scoring refuses it until each finding is read and marked `tp` or `fp`.

A label file has `findings` (verdict tp or fp, plus the true parameters a careful reader can
determine, `unknown` where they cannot), `missed` (real uses the detector did not report) and
`accepted_skips` (files over the size limit that were checked by hand). A finding with no label is
an error, never counted. A `missed` entry becomes a true positive once a rule exists.

### Rubric

A finding is a **true positive** when the identifier resolves to the real crypto package and the
code uses or selects that algorithm (tests, fixtures, forked copies of the standard library and
lookup tables that name algorithms all count; comments, strings and look-alikes do not).
Parameters are the values a careful reader of that file plus its package constants can
determine; a value reached only through a variable or argument is `unknown`.

### Limits of this benchmark (read before quoting numbers)

- Label files were seeded from the detector's own output (`--worksheet` pre-fills each finding and its reported parameters) and then reviewed by an AI agent. A reviewer who sees the answer first can miss a wrong one, so agreement here is weaker evidence than an independent labelling. I read every finding and, for unresolved parameters, the surrounding code, but did not independently re-derive the known ones.
- Labels are written by an AI agent that read every finding; the `spot_check` field records
  how much a human re-checked. **Until it is filled in, treat precision as unaudited.**
- Recall is against the declared scope plus an API audit, so it is not an independent estimate.
  `docs/COVERAGE.md` lists what is out of scope and how large it is.
- The `test` split is small (72 findings) because three of its four repositories are crypto-light.
- Precision of an identifier-based detector is high by construction; the informative numbers are
  recall, parameter accuracy and the coverage table.

## Independent (blind) benchmark

The seeded labels above share the detector's blind spots. This second check does not.
Six labellers (Claude Sonnet subagents) listed every in-scope crypto use in a seeded random
sample of crypto-importing Go files (`bench/blind/sample.json`: 72 files, 18 repos, 6 of them
`holdout` repos chosen after the rules were frozen). They never saw the detector, its rules or
its output. `cargo run --release --example accuracy -- --blind` compares the two lists, pairs
them by maximum matching (+/-2 lines), and refuses to score until every disagreement has a
ruling in `bench/blind/<repo>.json`.

First run (2026-12-04, 459 labelled uses):

| | |
|---|---|
| Agreed uses (TP) | 104 |
| False positives / in-scope misses ruled | 0 / 0 |
| Real uses in documented gaps (`known_gap`) | 324 |
| **Overall recall including gaps** | **24.3%** |
| In-scope recall | 100% (104 of 104) |

After the TLS cipher-suite rules (same files, so no longer unseen): 152 agreed uses, 0 false
positives, 277 known-gap uses, **overall recall 35.4%**. The 48 cipher-suite rulings became stale
and were removed. This is a tuned number; only fresh repos give an untuned one.

After the `elliptic.P*` curve-value rule (also tuned on these files): 164 agreed uses, 0 false
positives, 266 known-gap uses, **overall recall 38.1%**.

Read the first-run table this way: what the detector reports is accurate, and what it covers it finds, but it
covers about a quarter of what a reader would call crypto use. The gaps are TLS cipher suites
(63), algorithm-name strings (28), library constants and curve constants such as JOSE algorithm
names, `tls.CurveP256`, `elliptic.P256` and OpenPGP (about 176), type assertions, aliased
wrappers and `sha1.Size` (about 57). Closing them is the next work, in that order.

Limits, stated plainly:
- Labellers are AI, not people, and one grepped `smallstep-certificates/authority/tls_test.go`
  instead of reading it. A human spot-check of the labels and rulings is still owed.
- The rulings were applied by rule (`neighbour of a covered use` -> `labeller_wrong`, no
  algorithm named -> `labeller_wrong`, everything else -> `known_gap`) by the same author as the
  detector, then sampled. They are auditable in the JSON files but not independent.
- 104 agreed uses give a precision lower bound of roughly 97% (rule of three), not "100%".
- Once rules are added for the gaps, these 72 files are no longer unseen. Fresh holdout
  repos are needed for the next honest number.

## Fresh-repository snapshot (2026-12-04, detector frozen at 99088c8)

Five repositories the detector had never been run on or tuned for (age, fulcio, pebble, step-cli,
nats-server; `holdout` split, 59 files sampled with seed 20261210 and committed before labelling)
were labelled blind by five Sonnet subagents using the same rubric as before, then scored:

| | TP | FP | detector misses | known gaps | in-scope recall | overall recall |
|---|---|---|---|---|---|---|
| 5 fresh repos | 69 | 0 | 15 | 69 | 82.1% | 45.1% |

- The 15 misses are real in-scope gaps: `crypto.SHA1` / `crypto.MD5` constants, `x509.MLDSA*`
  constants and `mldsa.MLDSA44/65/87()` parameter-set calls.
- The 69 known gaps are string-literal algorithm names (`"ssh-rsa"`, `case "rsa"`), `x/crypto/ssh`
  constants and third-party or internal library APIs (age, jose, nkeys, hpke, nistec): the documented gaps.
- 0 false positives means no detector finding lacked a labeller entry; precision of an
  identifier-based detector is high by construction (see limits above).
- Rulings on the 104 disagreements were applied by rule from the labeller's own note
  (`bench/blind/*.json` reasons), not use by use by a human; the `[string]`/`[ssh]` notes became
  known gaps, unsure items out of scope, same-use duplicates labeller errors.
- After this snapshot the misses are being fixed, so these repositories stop being untuned. Quote the
  numbers above, not any later run on these repositories.

### After the fixes (same day)

The 15 misses and the cheapest known gaps were then fixed, so the five repositories above are no
longer untuned and these numbers must not be quoted as generalisation:

- new rules: `crypto.SHA1` / `crypto.MD5` constants, `x509.MLDSA*`, standalone `mldsa.MLDSA44/65/87()`,
  `golang.org/x/crypto/ssh` key and certificate algorithm constants, go-jose and golang-jwt algorithm
  constants (any major version);
- a real bug found on the way: an unaliased import of a `/vN` path (`github.com/golang-jwt/jwt/v5`)
  bound the name `v5` instead of `jwt`, so every such use was invisible.
- all 18 earlier blind-labelled repositories plus the five: 274 TP, 0 FP, 0 detector misses,
  313 known gaps; overall recall 46.7% (was 38.1% before this session's work). Still-uncovered
  categories: other third-party libraries (age, openbao, nkeys, hpke), string-literal algorithm names,
  method calls on values.
- the corpus labels for the new rules were added mechanically after checking that the line contains the
  identifier the rule matches (the import path is resolved by the detector); they are not independent labels.

### Strings and third-party libraries (same day, tuned)

Exact whole-literal SSH wire names (`"ssh-rsa"`, `"ecdsa-sha2-nistp256"`, `"curve25519-sha256"` ...) and JOSE
names (`"RS256"`, `"ES256"`, `"EdDSA"`) are now findings (`go.string.ssh.*`, `go.string.jose.*`), always low
confidence because a literal may be a label or a log line; prose, pasted key lines and anything longer than a
name are not matched. Rules were added for `filippo.io/age`, NATS `nkeys` and `nacl/box`. Overall recall on all
23 blind-labelled repositories is now 53.3% (315 TP, 0 FP, 0 misses, 276 known gaps). These repositories are
tuned; the only untuned figure remains the fresh-repository snapshot above. The corpus labels for the new rules
were added mechanically after checking that the literal or identifier is on the line.

## Python (experimental), first measurement

4 repositories (paramiko, PyJWT, certbot, cryptography), 12 random crypto-importing files each, labelled
blind by Sonnet subagents (`bench/python/blind.json`; scorer `bench/tools/score_python.py`). One file
(`test_hpke.py`, 234 labels) was excluded because its labeller generated labels with a regex rather than
reading it. Result: 44 TP, 0 FP, 208 misses, 136 known gaps (string and key-loading cases), 63 out of scope
(labeller unsure). In-scope recall 17.5%, overall 11.3%. Misses are mostly DSA and ML-DSA calls in the
cryptography test suite, paramiko key classes, and certbot constants. Not tuned against this sample yet,
so it is a fair first number. Of 473 labels, 430 were unmatched at first; every disagreement was ruled by me
from the labeller's note, not re-read line by line, so the rulings are not independently audited.

## Config files (nginx, Apache, OpenSSH, OpenSSL), first measurement

45 real config files from 6 repositories (certbot, nginx-proxy, h5bp nginx and Apache configs, OpenSSL's test
configs, OpenSSH), sample frozen before labelling (`bench/config/sample.json`), labelled blind by two Sonnet
subagents (458 uses, `bench/config/blind.json`), scored by `bench/tools/score_config.py` (`make bench-config`).
A line counts once per algorithm: a 20-suite cipher line is one setting.

**This number is tuned, not held out.** The first run produced 519 disagreements; I fixed the detector for
every real miss the sample exposed (`MaxProtocol`, OpenSSL test configs, `.tmpl` templates, any `.conf`,
`SignatureAlgorithms` lists, `@SECLEVEL` suffixes, alias combinations such as `EECDH+aRSA`, Apache
`SSLOpenSSLConfCmd`, TSA `digests`, brainpool curves) and then re-scored. There is no untuned config figure yet.

| | |
| --- | --- |
| Matched labels | 320 |
| Detector-only, ruled correct | 31 (all cipher aliases; see below) |
| True positives | 351 |
| False positives | 0 |
| Misses | 0 |
| Known gaps | 13 (`SSLProtocol all -SSLv2 ...`: effective versions depend on the OpenSSL build; reported as a note) |
| Precision / in-scope recall / overall recall | 100% / 100% / 96.4% |

Caveats, plainly:
- The 31 detector-only findings are cipher aliases (`aECDSA`, `kRSA`, `EECDH+aRSA`). My labeller rubric told
  labellers aliases name no algorithm, which was my error; I ruled the detector right. That is my judgment
  over my own rubric, not independent agreement. Without those rulings: 320 matched, 31 unmatched findings.
- 100% recall on 45 files, 6 repositories and most of them OpenSSL/certbot test fixtures is not a claim about
  production configs. Expect lower on unseen files; the next step is a fresh, untuned sample.
- Rulings were made by one person (me) from the file text, not independently audited.

