#!/usr/bin/env bash
# Runs a command; on failure, puts the last lines of its output into one error annotation
# so the failure is readable from the checks page without opening the raw log.
set -o pipefail
log="$(mktemp)"
"$@" 2>&1 | tee "$log"
rc=${PIPESTATUS[0]}
if [ "$rc" -ne 0 ]; then
  msg=$(tail -n "${CI_TAIL:-80}" "$log" | sed -e 's/%/%25/g' -e 's/\r//g' | awk 'BEGIN{ORS="%0A"}{print}')
  echo "::error title=$(basename "$1") failed (exit $rc)::${msg}"
fi
exit "$rc"
