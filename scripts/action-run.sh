#!/usr/bin/env bash
# Run vantage for the GitHub Action: scan, write SARIF, keep the real exit code.
# Inputs come from the environment so nothing user-controlled is interpolated into a shell.
set -uo pipefail

bin="${VANTAGE_BIN:?VANTAGE_BIN is required}"
path="${INPUT_PATH:-.}"
sarif="${INPUT_SARIF:?INPUT_SARIF is required}"
args=(scan "$path" --format sarif)

if [[ -n "${INPUT_BASELINE:-}" ]]; then
  if [[ -f "$INPUT_BASELINE" ]]; then
    args+=(--baseline "$INPUT_BASELINE")
    [[ -n "${INPUT_FAIL_ON:-}" ]] && args+=(--fail-on "$INPUT_FAIL_ON")
  else
    echo "::notice::baseline $INPUT_BASELINE not found; reporting all findings without a gate"
  fi
elif [[ -n "${INPUT_FAIL_ON:-}" ]]; then
  echo "::warning::fail-on needs a baseline; ignoring it"
fi

"$bin" "${args[@]}" > "$sarif"
code=$?

case "$code" in
  0) echo "vantage: scan complete, nothing failed the gate" ;;
  4) echo "::error::vantage found new findings matching fail-on" ;;
  3) echo "::error::vantage scan was incomplete (see notifications in the SARIF)" ;;
  *) echo "::error::vantage failed with exit code $code" ;;
esac
[[ -n "${GITHUB_OUTPUT:-}" ]] && echo "exit-code=$code" >> "$GITHUB_OUTPUT"
exit "$code"
