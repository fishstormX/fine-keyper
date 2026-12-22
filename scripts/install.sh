#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
# The installer runs before the binary is available. Share plain UTF-8
# messages with PowerShell without requiring a JSON parser or evaluating data.
language=${KEYPER_LANG:-}
if [ -z "$language" ] && [ "$(uname -s)" = Darwin ]; then
  language=$(/usr/bin/defaults read -g AppleLanguages 2>/dev/null | sed -n '2s/[^a-zA-Z]*\([a-zA-Z][a-zA-Z]\).*/\1/p')
fi
language=${language:-${LC_ALL:-${LC_MESSAGES:-${LANGUAGE:-${LANG:-en}}}}}
language=$(printf '%.2s' "$language" | tr 'A-Z' 'a-z')
case "$language" in zh|ja|ko|es|fr) ;; *) language=en ;; esac
while IFS='|' read -r code installed run add_path conflict failed; do
  [ "$code" != "$language" ] || break
done < scripts/install-messages.txt

bin_dir=${KEYPER_BIN_DIR:-"$HOME/.local/bin"}
mkdir -p "$bin_dir"
for name in keyper fkeyper; do
  dest="$bin_dir/$name"
  if command -v "$name" >/dev/null 2>&1 || [ -e "$dest" ] || [ -L "$dest" ]; then continue; fi
  tmp=$(mktemp -d "$bin_dir/.keyper-build.XXXXXX")
  trap 'rm -f "$tmp/keyper"; rmdir "$tmp"' EXIT
  go build -trimpath -o "$tmp/keyper" . || { echo "$failed" >&2; exit 1; }
  ln "$tmp/keyper" "$dest"
  printf '%s  %s\n%s  "%s" init\n%s  %s\n' "$installed" "$dest" "$run" "$dest" "$add_path" "$bin_dir"
  exit 0
done
echo "$conflict" >&2
exit 1
