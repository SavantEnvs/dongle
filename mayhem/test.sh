#!/usr/bin/env bash
#
# mayhem/test.sh — RUN dongle's own Go unit tests (known-answer encode/hash/encrypt/sign vectors
# built by mayhem/build.sh as per-package test binaries) and report CTRF counts.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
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

shopt -s nullglob
bins=("$SRC"/mayhem-build/tests/*.test)
if [ "${#bins[@]}" -eq 0 ]; then
  echo "test.sh: no test binaries — mayhem/build.sh did not build them" >&2
  emit_ctrf "go-test" 0 1 0
  exit 1
fi

passed=0; failed=0; skipped=0
for b in "${bins[@]}"; do
  dir="$(cat "${b%.test}.dir")"
  out="$(cd "$dir" && "$b" -test.v 2>&1)"; rc=$?
  p=$(grep -cE '^\s*--- PASS:' <<<"$out"); f=$(grep -cE '^\s*--- FAIL:' <<<"$out"); s=$(grep -cE '^\s*--- SKIP:' <<<"$out")
  # a binary that exited non-zero without reporting a failed test (panic, build/link problem) is a failure
  if [ "$rc" -ne 0 ] && [ "$f" -eq 0 ]; then f=1; echo "$out" | tail -20; fi
  [ "$f" -gt 0 ] && echo "$out" | grep -E -- '--- FAIL' | head -20
  passed=$((passed+p)); failed=$((failed+f)); skipped=$((skipped+s))
done
# a no-op/neutered test binary reports nothing: require real assertions to have run
[ "$passed" -gt 100 ] || { echo "test.sh: only $passed tests passed — suite did not run" >&2; failed=$((failed+1)); }
emit_ctrf "go-test" "$passed" "$failed" "$skipped"
