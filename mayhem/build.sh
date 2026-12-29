#!/usr/bin/env bash
#
# mayhem/build.sh — build dongle's go-fuzz harnesses as ASan libFuzzer binaries
# (go-fuzz-build -libfuzzer + clang link) and pre-build the project's own test binaries.
#
# Runs inside the commit image as `mayhem` in /mayhem. GOROOT/GOPATH/GOMODCACHE are pinned by the
# Dockerfile ENV under /opt/toolchains. Air-gapped re-runnable: modules resolve from the in-image
# module cache (file proxy first); the network only fills cache misses on the first online build.
set -euo pipefail

[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
# OSS-Fuzz Go path is ASan-only for the libFuzzer link.
: "${SANITIZER_FLAGS=-fsanitize=address}"
: "${MAYHEM_JOBS:=$(nproc)}"
export CC CXX LIB_FUZZING_ENGINE SANITIZER_FLAGS MAYHEM_JOBS
: "${GO_DEBUG_FLAGS:=-g -gdwarf-3}"

export GOFLAGS="${GOFLAGS:--mod=mod}"
export GOPROXY="${GOPROXY:-file://$(go env GOMODCACHE)/cache/download,https://proxy.golang.org,direct}"

cd "$SRC"
go version

# go-fuzz-build needs go-fuzz-dep on the module graph (resolves from the cache offline).
go get github.com/dvyukov/go-fuzz/go-fuzz-dep

mkdir -p "$SRC/mayhem-build"

# LeakSanitizer off (fleet policy): ASan/UBSan stay active.
LSAN_O="$SRC/mayhem-build/lsan_off.o"
$CXX $SANITIZER_FLAGS $GO_DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o "$LSAN_O"

# NOTE: the pinned go-fuzz-build already emits LLVMFuzzerInitialize (waits for Go runtime init) in the
# archive, so the template's go_runtime_ready.c shim would be a duplicate symbol and is not linked.

# target name -> harness package dir
declare -A HARNESS=(
  [dongle_decode]=mayhem/fuzz_decode
  [dongle_keypair]=mayhem/fuzz_keypair
  [dongle_decrypt]=mayhem/fuzz_decrypt
  [dongle_asym]=mayhem/fuzz_asym
  [dongle_stream]=mayhem/fuzz_stream
)
for TARGET in "${!HARNESS[@]}"; do
  echo "=== building $TARGET (go-fuzz-build -libfuzzer) ==="
  (
    cd "$SRC/${HARNESS[$TARGET]}"
    go-fuzz-build -libfuzzer -o "$SRC/mayhem-build/$TARGET.a"
  )
  $CXX $SANITIZER_FLAGS $LIB_FUZZING_ENGINE $GO_DEBUG_FLAGS "$LSAN_O" \
      "$SRC/mayhem-build/$TARGET.a" -o "/mayhem/$TARGET"
  nm "/mayhem/$TARGET" | grep ' T LLVMFuzzerInitialize$' >/dev/null \
    || { echo "build.sh: LLVMFuzzerInitialize missing from /mayhem/$TARGET" >&2; exit 1; }
  echo "built /mayhem/$TARGET"
done

# Project test suite, NORMAL flags (no sanitizers): one test binary per package; test.sh only runs them.
rm -rf "$SRC/mayhem-build/tests"; mkdir -p "$SRC/mayhem-build/tests"
GOFLAGS= go list -f '{{if or .TestGoFiles .XTestGoFiles}}{{.ImportPath}} {{.Dir}}{{end}}' ./coding/... ./crypto/... ./hash/... ./internal/... . \
  | while read -r imp dir; do
      name="$(echo "$imp" | tr '/' '_')"
      GOFLAGS= go test -c -o "$SRC/mayhem-build/tests/$name.test" "$imp"
      echo "$dir" > "$SRC/mayhem-build/tests/$name.dir"
    done
echo "build.sh complete"
