#!/usr/bin/env bash
# Runs a command; on failure, puts the useful part of its output into one error annotation
# so the failure is readable from the checks page without opening the raw log.
set -o pipefail
log="$(mktemp)"
"$@" 2>&1 | tee "$log"
rc=${PIPESTATUS[0]}
if [ "$rc" -ne 0 ]; then
  if grep -q "What went wrong" "$log"; then
    body=$( { grep -E '^(e: |w: .*error|error[:\[]|ERROR:|FAILURE:)' "$log" | grep -v '^w: ' | head -n 60
              sed -n '/\* What went wrong:/,/\* Try:/p' "$log" | head -n 60; } )
  else
    body=$(tail -n "${CI_TAIL:-80}" "$log")
  fi
  msg=$(printf '%s\n' "$body" | cut -c1-400 | sed -e 's/%/%25/g' -e 's/\r//g' | awk 'BEGIN{ORS="%0A"}{print}')
  echo "::error title=$(basename "$1") failed (exit $rc)::${msg}"
fi
exit "$rc"
