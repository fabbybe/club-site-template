#!/usr/bin/env bash
# Runs the offline test-suite (no network, no real mail). Requires: pip install -r portal/requirements.txt
cd "$(dirname "$0")/.." || exit 1
export CLUB_TZ_LABEL="${CLUB_TZ_LABEL:-PT}"
export CLUB_TIMEZONE="${CLUB_TIMEZONE:-America/Los_Angeles}"   # the tests assume a US Pacific clock
fail=0
for t in tests/test_*.py; do
  printf '%-40s' "$t"
  if "${PYTHON:-python3}" "$t" >/tmp/club-test.log 2>&1; then echo ok; else echo FAIL; tail -5 /tmp/club-test.log; fail=1; fi
done
exit $fail
