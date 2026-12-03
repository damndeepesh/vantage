#!/usr/bin/env bash
# Fetch the benchmark corpus at pinned commits into bench/.cache/<name>/ (gitignored).
# Usage: scripts/bench-fetch.sh [name ...]   (default: every repo in bench/corpus.json)
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
manifest="$root/bench/corpus.json"
cache="$root/bench/.cache"
command -v jq >/dev/null || { echo "bench-fetch: jq is required" >&2; exit 2; }

if [ "$#" -gt 0 ]; then
  names=("$@")
else
  names=()
  while IFS= read -r n; do names+=("$n"); done < <(jq -r '.repos[].name' "$manifest")
fi

mkdir -p "$cache"
for name in "${names[@]}"; do
  url=$(jq -er --arg n "$name" '.repos[] | select(.name == $n) | .url' "$manifest") \
    || { echo "bench-fetch: unknown repo '$name'" >&2; exit 2; }
  commit=$(jq -r --arg n "$name" '.repos[] | select(.name == $n) | .commit' "$manifest")
  dir="$cache/$name"
  if [ "$(git -C "$dir" rev-parse HEAD 2>/dev/null || true)" = "$commit" ]; then
    echo "$name: already at $commit"
    continue
  fi
  rm -rf "$dir"
  git init -q "$dir"
  git -C "$dir" fetch -q --depth 1 "$url" "$commit"
  git -C "$dir" -c advice.detachedHead=false checkout -q FETCH_HEAD
  got=$(git -C "$dir" rev-parse HEAD)
  [ "$got" = "$commit" ] || { echo "bench-fetch: $name resolved to $got, expected $commit" >&2; exit 1; }
  echo "$name: fetched $commit"
done
