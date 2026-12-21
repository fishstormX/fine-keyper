#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
bin_dir=${KEYPER_BIN_DIR:-"$HOME/.local/bin"}
mkdir -p "$bin_dir"
for name in keyper fkeyper; do
  dest="$bin_dir/$name"
  if command -v "$name" >/dev/null 2>&1 || [ -e "$dest" ] || [ -L "$dest" ]; then continue; fi
  tmp=$(mktemp -d "$bin_dir/.keyper-build.XXXXXX")
  trap 'rm -f "$tmp/keyper"; rmdir "$tmp"' EXIT
  go build -trimpath -o "$tmp/keyper" .
  ln "$tmp/keyper" "$dest"
  printf 'Installed %s\nRun: "%s" init\nAdd %s to PATH if needed.\n' "$dest" "$dest" "$bin_dir"
  exit 0
done
echo 'Both keyper and fkeyper exist. Choose a destination manually with go build -o.' >&2
exit 1
