#!/usr/bin/env bash
# Fetch the config-file benchmark repositories at the commits pinned in bench/config/sample.json
# into bench/.cache/cfg/<repo> (gitignored). Usage: scripts/bench-fetch-config.sh
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
dest="$root/bench/.cache/cfg"
mkdir -p "$dest"
declare -a repos=(
  "certbot https://github.com/certbot/certbot"
  "nginx-proxy https://github.com/nginx-proxy/nginx-proxy"
  "server-configs-nginx https://github.com/h5bp/server-configs-nginx"
  "server-configs-apache https://github.com/h5bp/server-configs-apache"
  "openssl https://github.com/openssl/openssl"
  "openssh-portable https://github.com/openssh/openssh-portable"
)
for entry in "${repos[@]}"; do
  name=${entry%% *}; url=${entry#* }
  commit=$(python3 -c "import json,sys;print(json.load(open('$root/bench/config/sample.json'))['commits']['$name'])")
  if [ ! -d "$dest/$name/.git" ]; then
    git init -q "$dest/$name"
    git -C "$dest/$name" remote add origin "$url"
  fi
  if [ "$(git -C "$dest/$name" rev-parse HEAD 2>/dev/null || true)" != "$commit" ]; then
    git -C "$dest/$name" fetch -q --depth 1 origin "$commit"
    git -C "$dest/$name" checkout -q --detach FETCH_HEAD
  fi
  echo "$name $commit"
done
