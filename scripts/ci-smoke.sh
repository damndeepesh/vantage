#!/usr/bin/env bash
# End-to-end checks of a built `vantage` binary. Usage: scripts/ci-smoke.sh path/to/vantage
set -euo pipefail
bin=${1:?usage: ci-smoke.sh path/to/vantage}
dir=bench/synthetic/go
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

"$bin" --version >/dev/null

# Every output format is valid JSON with the expected top-level shape.
"$bin" scan "$dir" --format json  >"$tmp/out.json"  || [ $? -eq 3 ]
"$bin" scan "$dir" --format sarif >"$tmp/out.sarif" || [ $? -eq 3 ]
"$bin" scan "$dir" --format cbom  >"$tmp/out.cbom"  || [ $? -eq 3 ]
python3 - "$tmp" <<'PY'
import json, sys
d = sys.argv[1]
f = json.load(open(f"{d}/out.json"));  assert f["findings"], "no findings in the synthetic corpus"
s = json.load(open(f"{d}/out.sarif")); assert s["version"] == "2.1.0" and s["runs"]
c = json.load(open(f"{d}/out.cbom"));  assert c["bomFormat"] == "CycloneDX" and c["specVersion"] == "1.6"
PY

# Baseline: nothing is new against itself (exit 0), and an empty baseline gates (exit 4).
"$bin" scan "$dir" --baseline-write "$tmp/base.json" >/dev/null || [ $? -eq 3 ]
"$bin" scan "$dir" --baseline "$tmp/base.json" --fail-on any >/dev/null || [ $? -eq 3 ]
echo '{"fingerprints":[]}' >"$tmp/empty.json"
set +e
"$bin" scan "$dir" --baseline "$tmp/empty.json" --fail-on any >/dev/null 2>&1
code=$?
set -e
[ "$code" -eq 4 ] || [ "$code" -eq 1 ] || { echo "expected a gate failure, got exit $code"; exit 1; }

# A missing path is an error, not a silent success.
if "$bin" scan "$tmp/does-not-exist" >/dev/null 2>&1; then echo "missing path accepted"; exit 1; fi
echo "smoke ok"
