#!/usr/bin/env bash
# Download a vantage release for this runner and verify its checksum. Prints the binary path.
set -euo pipefail

version="${INPUT_VERSION:?INPUT_VERSION is required}"
dest="${RUNNER_TEMP:?RUNNER_TEMP is required}/vantage-bin"
repo="damndeepesh/vantage"

case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) target=x86_64-unknown-linux-gnu ;;
  Linux-aarch64) target=aarch64-unknown-linux-gnu ;;
  Darwin-x86_64) target=x86_64-apple-darwin ;;
  Darwin-arm64) target=aarch64-apple-darwin ;;
  *) echo "unsupported runner: $(uname -s)-$(uname -m)" >&2; exit 1 ;;
esac

# A moving "latest" would make a CI gate change under people's feet, so a version is required.
if [[ ! "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]]; then
  echo "version must be an exact tag like v0.1.0, got: $version" >&2
  exit 1
fi

name="vantage-${version}-${target}"
base="https://github.com/${repo}/releases/download/${version}"
mkdir -p "$dest"
curl -fsSL --proto '=https' --tlsv1.2 -o "$dest/$name.tar.gz" "$base/$name.tar.gz"
curl -fsSL --proto '=https' --tlsv1.2 -o "$dest/$name.tar.gz.sha256" "$base/$name.tar.gz.sha256"
(cd "$dest" && shasum -a 256 -c "$name.tar.gz.sha256")
# The checksum travels with the tarball, so it only catches corruption. The build attestation
# proves where the binary came from; verify it whenever the GitHub CLI is available.
if command -v gh > /dev/null; then
  gh attestation verify "$dest/$name.tar.gz" --repo "$repo" > /dev/null \
    || { echo "attestation verification failed for $name.tar.gz" >&2; exit 1; }
else
  echo "::warning::gh not found; only the checksum was verified, not the build attestation" >&2
fi
tar xzf "$dest/$name.tar.gz" -C "$dest"
echo "$dest/$name/vantage"
