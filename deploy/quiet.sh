#!/usr/bin/env bash
# Run a command without showing its output, because these logs are public and Wrangler
# prints Worker addresses and account details. On failure only known error codes appear.
set -uo pipefail
what="$1"; shift
log="$(mktemp)"; trap 'rm -f "$log"' EXIT
if "$@" > "$log" 2>&1; then
  echo "$what: done"
else
  rc=$?
  codes="$(grep -oE '\[code: [0-9]+\]|HTTP [45][0-9]{2}|^not ok [0-9]+' "$log" | sort -u | head -5 | tr '\n' ' ')"
  echo "::error::$what failed (exit $rc) ${codes}"
  exit "$rc"
fi
