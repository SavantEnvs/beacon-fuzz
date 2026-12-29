#!/usr/bin/env bash
#
# mayhem/build.sh — build the bls-fuzz cargo-fuzz targets (additive crate mayhem/fuzz) as ASan libFuzzer
# binaries, plus the known-answer test binaries (normal flags) for mayhem/test.sh.
# Runs in the commit image as `mayhem` in /mayhem. CARGO_HOME=/opt/toolchains/rust/cargo and blst's
# source in /opt/toolchains/deps/blst-4f68409 are pinned by the Dockerfile; no `--offline` here (the
# PATCH re-run exports CARGO_NET_OFFLINE=true), crates resolve from the in-image cache.
set -euo pipefail

# clang rejects SOURCE_DATE_EPOCH='' — must be unset or a valid integer.
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${MAYHEM_JOBS:=$(nproc)}"
export CARGO_BUILD_JOBS="$MAYHEM_JOBS"

cd "$SRC"

FUZZ_DIR="mayhem/fuzz"
TRIPLE="x86_64-unknown-linux-gnu"

# DWARF<4 debug info (SPEC §6.2 item 10), threaded through RUSTFLAGS.
: "${RUST_DEBUG_FLAGS:=-Cdebuginfo=2 -Zdwarf-version=3}"
FUZZ_RUSTFLAGS="${RUSTFLAGS:-} --cfg fuzzing -Zsanitizer=address -Cforce-frame-pointers ${RUST_DEBUG_FLAGS}"

# blst is C: the cc crate compiles it with $CFLAGS, so hand it the base image's $SANITIZER_FLAGS (ASan+UBSan,
# halting; an explicit empty value = no sanitizers) at DWARF 3. rustc's link step does not know about UBSan, so
# ask for its runtime explicitly when UBSan is on.
FUZZ_CFLAGS="${SANITIZER_FLAGS:-} -gdwarf-3"
LSAN_OFF_OBJ="$SRC/$FUZZ_DIR/target/lsan_off.o"
mkdir -p "$(dirname "$LSAN_OFF_OBJ")"
${CXX:-clang++} ${SANITIZER_FLAGS:-} -gdwarf-3 -c mayhem/lsan_off.cc -o "$LSAN_OFF_OBJ"
FUZZ_RUSTFLAGS="$FUZZ_RUSTFLAGS -Clink-arg=$LSAN_OFF_OBJ"
case "${SANITIZER_FLAGS:-}" in *undefined*) FUZZ_RUSTFLAGS="$FUZZ_RUSTFLAGS -Clink-arg=-fsanitize=undefined" ;; esac

FUZZ_TARGETS=()
for f in "$FUZZ_DIR"/fuzz_targets/*.rs; do
  FUZZ_TARGETS+=("$(basename "${f%.*}")")
done
[ "${#FUZZ_TARGETS[@]}" -gt 0 ] || { echo "ERROR: no fuzz targets under $FUZZ_DIR/fuzz_targets/" >&2; exit 1; }

echo "=== cargo fuzz build (ASan via RUSTFLAGS) ==="
echo "RUSTFLAGS=$FUZZ_RUSTFLAGS"
echo "targets: ${FUZZ_TARGETS[*]}"

for t in "${FUZZ_TARGETS[@]}"; do
  echo "--- building fuzz target: $t ---"
  (cd mayhem/lib && CFLAGS="$FUZZ_CFLAGS" RUSTFLAGS="$FUZZ_RUSTFLAGS" cargo fuzz build --fuzz-dir ../fuzz -O --debug-assertions "$t")
  bin="$SRC/$FUZZ_DIR/target/$TRIPLE/release/$t"
  [ -x "$bin" ] || { echo "ERROR: expected fuzz binary not found at $bin" >&2; exit 1; }
  cp "$bin" "/mayhem/$t"
  echo "built /mayhem/$t"
done

# Known-answer test binaries (mayhem/lib/tests): the project's NORMAL flags (no sanitizer).
echo "=== cargo test --no-run (normal flags) ==="
(cd mayhem/lib && env -u RUSTFLAGS -u CFLAGS cargo test --tests --no-run)

echo "build.sh complete"
