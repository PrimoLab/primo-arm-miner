#!/data/data/com.termux/files/usr/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 PrimoLab (primolab.dev)
# Part of Primo ARM Miner. Additional terms under section 7 of the GNU GPL
# version 3 apply to this file: see the NOTICE file.

#
# Build a SELF-CONTAINED Android miner binary for the APK and stage it (+ libc++)
# into jniLibs. The stock build_termux.sh binary dynamically links Termux's
# libcurl/libjansson/libc++ — none present in the app sandbox. This relinks the
# miner against STATIC curl + jansson (build_static_deps_termux.sh) so the only
# remaining dynamic deps are bionic system libs + libc++, which we bundle.
#
# Run from anywhere; resolves the repo root itself. Verified on a rooted S10+:
# resulting binary mines in-app at ~30-39 MH/s sha256d.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
SDEPS="${SDEPS:-$HOME/primo-sdeps}"
PREFIX="${PREFIX:-/data/data/com.termux/files/usr}"
JNI="$ROOT/android/app/src/main/jniLibs/arm64-v8a"

# 1. static curl + jansson
bash "$ROOT/android/build_static_deps_termux.sh"

# 2. sysroot-aware clang-16 wrappers (minted by build_termux.sh on first run)
# Re-minted when they point at another toolchain than CLANG_PREFIX (they
# embed its absolute path; an existing set used to win over a new prefix).
W="$ROOT/.clang16-wrappers"
WANT_PREFIX="${CLANG_PREFIX:-$HOME/clang-16}"
if [ ! -x "$W/clang++" ] || ! grep -qF "\"$WANT_PREFIX/bin/clang++\"" "$W/clang++"; then
  echo "==> minting clang-16 wrappers for $WANT_PREFIX via build_termux.sh"
  CLANG_PREFIX="$WANT_PREFIX" bash "$ROOT/build_termux.sh"
fi

# RandomX (Monero) — build the vendored static lib on-device unless opted out.
# Needs `pkg install cmake`. PRIMO_RANDOMX=0 skips it and drops the algorithm
# (CLI and bench builds only: build_apk_termux.sh refuses such a library,
# because the app always offers Monero).
PRIMO_RANDOMX="${PRIMO_RANDOMX:-1}"
RANDOMX_LIB="$ROOT/third_party/RandomX/build/librandomx.a"
RANDOMX_MAKEVARS=""
RANDOMX_LINK_LIB=""
if [ "$PRIMO_RANDOMX" != "0" ]; then
  command -v cmake >/dev/null 2>&1 || { echo "ERROR: cmake needed for RandomX (pkg install cmake), or run with PRIMO_RANDOMX=0" >&2; exit 1; }
  echo "==> building vendored RandomX static lib (its own cmake, our clang-16)"
  # Relative target: the Makefile rule is the relative path, so the absolute
  # $RANDOMX_LIB is "No rule to make target" to make.
  make -C "$ROOT" third_party/RandomX/build/librandomx.a CC="$W/clang" CXX="$W/clang++"
  [ -f "$RANDOMX_LIB" ] || { echo "ERROR: librandomx.a not produced" >&2; exit 1; }
  RANDOMX_LINK_LIB="$RANDOMX_LIB"
else
  # Keep the miner objects free of RandomX symbols so the relink stays clean.
  RANDOMX_MAKEVARS="PRIMO_RANDOMX=0"
fi

# 3. compile against the static-dep headers (the make link step is a throwaway —
#    it links dynamically and may fail; we relink static next). A nonzero make
#    is tolerated ONLY for the link step: verify below that every source
#    actually produced its object, so a real compile error fails loudly here
#    instead of surfacing as a confusing relink failure.
echo "==> compiling miner objects"
make clean >/dev/null 2>&1 || true
make -j"$(nproc)" $RANDOMX_MAKEVARS \
  CC="$W/clang" CXX="$W/clang++" PRIMO_LINKER=lld \
  PRIMO_A53_ERRATA=0 \
  PRIMO_EXTRA_CFLAGS="-I$SDEPS/include -DCURL_STATICLIB" \
  PRIMO_EXTRA_CXXFLAGS="-I$SDEPS/include -DCURL_STATICLIB" \
  || echo "==> make exited nonzero (OK if only the throwaway link failed) — verifying objects"
missing=0
# The Makefile's own object list for this configuration: the relink below
# must not pick up stale objects from a build with other options.
# shellcheck disable=SC2086 # RANDOMX_MAKEVARS is a make argument list
# (Only the *.o words: the Makefile may print a toolchain notice on stdout.)
OBJS=$(make -s print-objects $RANDOMX_MAKEVARS CC="$W/clang" CXX="$W/clang++" | tr ' ' '\n' | grep '\.o$' | tr '\n' ' ')
[ -n "$OBJS" ] || { echo "ERROR: make print-objects gave no object list" >&2; exit 1; }
for o in $OBJS; do
  if [ ! -f "$o" ]; then
    echo "ERROR: compile failed — missing $o" >&2
    missing=1
  fi
done
[ "$missing" -eq 0 ] || exit 1

# 4. relink explicitly against the static archives. (The Makefile's
#    PRIMO_LDLIBS_OVERRIDE didn't survive being passed over SSH; an explicit
#    relink is unambiguous. Objects are LTO bitcode — lld links them fine, and
#    librandomx.a is an ordinary (non-LTO) archive like curl/jansson.)
echo "==> relinking static"
#    C++ runtime: RandomX needs real libc++ symbols (std::__ndk1 string etc).
#    The driver's implicit -lc++ resolves to /system/lib64/libc++.so (std::__1
#    only) → undefined symbols. Link Termux's libc++_shared.so explicitly and
#    suppress the implicit one; we bundle that exact lib next to the binary.
#    mbedTLS archives follow libcurl (link order matters for static archives:
#    curl pulls tls -> x509 -> crypto).
#    The hot hashing code is pinned at a page-aligned place (src/hot-symbols.txt).
#    Linked with the wrapper's own link command MINUS its -rpath into Termux's
#    prefix: libprimo.so must not carry a RUNPATH into another app's private
#    directory (MinerService's LD_LIBRARY_PATH is what finds libc++_shared.so).
LINK_CMD=$(sed -n 's/^  exec \(.*\) "\$@"$/\1/p' "$W/clang++" | head -1 | sed 's/ -Wl,-rpath,[^ ]*//g')
[ -n "$LINK_CMD" ] || { echo "ERROR: cannot read the link command from $W/clang++" >&2; exit 1; }
# shellcheck disable=SC2086 # OBJS is a word list of object paths
eval "$LINK_CMD" $OBJS \
  -flto -pthread -fuse-ld=lld -nostdlib++ \
  -Wl,--symbol-ordering-file=src/hot-symbols.txt -Wl,--no-warn-symbol-ordering \
  "$SDEPS/lib/libcurl.a" \
  "$SDEPS/lib/libmbedtls.a" "$SDEPS/lib/libmbedx509.a" "$SDEPS/lib/libmbedcrypto.a" \
  "$SDEPS/lib/libjansson.a" $RANDOMX_LINK_LIB \
  "$PREFIX/lib/libc++_shared.so" -lm \
  -o primo-arm-miner

echo "==> NEEDED (want only libm/libc++/libdl/libc):"
readelf -d primo-arm-miner | grep NEEDED
if readelf -d primo-arm-miner | grep -q 'RUNPATH\|RPATH'; then
  echo "ERROR: libprimo.so has a RUNPATH/RPATH:" >&2
  readelf -d primo-arm-miner | grep 'RUNPATH\|RPATH' >&2
  exit 1
fi

# 5. stage libprimo.so + libc++_shared.so (the NEEDED name — MinerService sets
#    LD_LIBRARY_PATH to this dir) into jniLibs
mkdir -p "$JNI"
rm -f "$JNI/libc++.so"   # pre-RandomX builds staged it under this name
cp primo-arm-miner "$JNI/libprimo.so"
cp "$PREFIX/lib/libc++_shared.so" "$JNI/libc++_shared.so"
echo "==> staged $JNI/{libprimo.so,libc++_shared.so}"
echo "==> now: cd android && bash build_apk_termux.sh"
