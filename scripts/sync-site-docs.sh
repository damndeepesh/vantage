#!/usr/bin/env bash
# Copy the repo docs shown on the website into site/content/docs/ with frontmatter.
# Run after editing ARCHITECTURE.md, SECURITY.md, CHANGELOG.md or docs/COVERAGE.md.
set -euo pipefail
cd "$(dirname "$0")/.."
out=site/content/docs
mkdir -p "$out"

emit() { # slug source title category summary
  local slug=$1 src=$2 title=$3 category=$4 summary=$5
  {
    printf -- '---\ntitle: "%s"\ncategory: "%s"\nsummary: "%s"\nsource: "%s"\n---\n\n' \
      "$title" "$category" "$summary" "$src"
    sed '1{/^# /d;}' "$src" | sed '1{/^$/d;}'
  } >"$out/$slug.md"
}

emit architecture ARCHITECTURE.md "Architecture" "Reference" \
  "How Vantage is built: the scan pipeline, components and the boundaries between them."
emit security SECURITY.md "Security policy" "Reference" \
  "How to report a vulnerability, the threat model and what Vantage guarantees."
emit changelog CHANGELOG.md "Changelog" "Reference" \
  "What changed in each release, following Keep a Changelog and SemVer."
emit coverage-gaps docs/COVERAGE.md "Coverage gaps" "Reference" \
  "The crypto APIs the Go detector does not look at yet, measured on pinned repositories."
echo "synced to $out"
