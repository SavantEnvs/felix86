#!/usr/bin/env bash
#
# mayhem/test.sh — RUNS the known-answer checks (mayhem/selftest.cc, built by build.sh with the project's
# normal flags): config/profile TOML loading, shebang scripts, ELF and PE classification.
# Each check prints `PASS <name>` / `FAIL <name>`; a binary that does nothing prints neither, so it fails
# the expected-count check below.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SRC:=/mayhem}"
cd "$SRC"

emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

EXPECTED=22
RUNNER="$SRC/build/normal/felix86-selftest"
if [ ! -x "$RUNNER" ]; then
  echo "missing $RUNNER: mayhem/build.sh did not build it" >&2
  emit_ctrf "felix86-selftest" 0 1 0
  exit 1
fi

out="$("$RUNNER" 2>&1)"
echo "$out"
passed=$(printf '%s\n' "$out" | grep -c '^PASS ')
failed=$(printf '%s\n' "$out" | grep -c '^FAIL ')
# every expected check must have reported: missing ones count as failed
missing=$(( EXPECTED - passed - failed ))
[ "$missing" -gt 0 ] && failed=$(( failed + missing ))

# Upstream's Catch2 unit tests (tests/Unit: mmap, shmat, paths): host-side code, no RISC-V needed. They run
# against a scratch rootfs directory and no config file. tests/FEX and tests/Binaries execute emitted RISC-V
# code, so they need a RISC-V host and are not built here.
UNIT="$SRC/build/normal/felix86-unit-tests"
if [ ! -x "$UNIT" ]; then
  echo "missing $UNIT: mayhem/build.sh did not build it" >&2
  emit_ctrf "felix86-selftest+catch2" "$passed" $(( failed + 1 )) 0
  exit 1
fi
scratch="$(mktemp -d)"
xml="$scratch/junit.xml"
FELIX86_ROOTFS="$scratch" FELIX86_NO_CONFIG_FILE=1 "$UNIT" -r junit -o "$xml" >"$scratch/unit.log" 2>&1
tail -n 20 "$scratch/unit.log"
UEXPECTED=700
utests=$(grep -m1 -o '<testsuite [^>]*' "$xml" 2>/dev/null | grep -o ' tests="[0-9]*"' | grep -o '[0-9]*')
ufail=$(grep -m1 -o '<testsuite [^>]*' "$xml" 2>/dev/null | grep -o ' failures="[0-9]*"' | grep -o '[0-9]*')
uerr=$(grep -m1 -o '<testsuite [^>]*' "$xml" 2>/dev/null | grep -o ' errors="[0-9]*"' | grep -o '[0-9]*')
utests=${utests:-0}; ufail=$(( ${ufail:-0} + ${uerr:-0} ))
echo "catch2 unit tests: $utests run, $ufail failed"
# a runner that did nothing (or crashed before reporting) must not pass
[ "$utests" -lt "$UEXPECTED" ] && ufail=$(( ufail + UEXPECTED - utests )) && utests=$UEXPECTED
upassed=$(( utests - ufail ))
[ "$upassed" -lt 0 ] && upassed=0
rm -rf "$scratch"
emit_ctrf "felix86-selftest+catch2" $(( passed + upassed )) $(( failed + ufail )) 0
