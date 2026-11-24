#!/data/data/com.termux/files/usr/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 PrimoLab (primolab.dev)
# Part of Primo ARM Miner. Additional terms under section 7 of the GNU GPL
# version 3 apply to this file: see the NOTICE file.

#
# Build the Primo ARM Miner APK *on an Android phone in Termux* (aarch64-native),
# bypassing Gradle/AGP entirely with the raw aapt2 -> kotlinc -> d8 -> apksigner
# pipeline. AGP in Termux is painful (it pulls x86 aapt2/d8 + wants a full SDK);
# this uses Termux's native tools directly.
#
# One-time deps:
#   pkg install openjdk-17 kotlin aapt aapt2 d8 apksigner android-tools zip
#
# Inputs you must stage first:
#   1. Build the SELF-CONTAINED native miner with android/build_native_termux.sh
#      — it stages app/src/main/jniLibs/arm64-v8a/{libprimo.so,libc++_shared.so}
#      itself (static curl/mbedTLS/jansson, bionic-only NEEDED deps). Do NOT
#      package the plain build_termux.sh binary: it links Termux's shared
#      libcurl/libjansson, which don't exist inside the app sandbox, so the
#      miner won't start (the preflight below rejects it when readelf exists).
#   2. android.jar (API 33) — NOT a Termux package; fetched automatically below
#      from a public platforms mirror into ~/.primo-android-sdk/ (override with
#      ANDROID_JAR=/path/to/android.jar).
#
# Output: build/primo-arm-miner.apk (debug-signed; install with `adb install` or tap).
set -euo pipefail

API=33
HERE=$(cd "$(dirname "$0")" && pwd)
APP="$HERE/app/src/main"
OUT="$HERE/build"
GEN="$OUT/gen"
CLASSES="$OUT/classes"
SDK_CACHE="${SDK_CACHE:-$HOME/.primo-android-sdk}"
ANDROID_JAR="${ANDROID_JAR:-$SDK_CACHE/android-$API/android.jar}"
JNILIB="$APP/jniLibs/arm64-v8a/libprimo.so"
PREFIX="${PREFIX:-/data/data/com.termux/files/usr}"

say() { printf '\033[1;32m==>\033[0m %s\n' "$*"; }
die() { printf '\033[1;31mERROR:\033[0m %s\n' "$*" >&2; exit 1; }

# --- preflight ---------------------------------------------------------------
for t in aapt2 d8 apksigner zipalign kotlinc keytool javac zip; do
  command -v "$t" >/dev/null 2>&1 || die "missing '$t' — run: pkg install openjdk-17 kotlin aapt aapt2 d8 apksigner android-tools zip"
done
[ -f "$JNILIB" ] || die "native miner not staged at $JNILIB (see header step 1)"
# The app offers Monero (RandomX) unconditionally (ProfileStore), so the miner
# it packages must have it: a PRIMO_RANDOMX=0 libprimo.so (fine for the CLI
# and bench artefacts) would list Monero in the app and refuse it at start.
# Only a build without RandomX carries this message.
if grep -qaF "randomx support was not built in" "$JNILIB"; then
  die "$JNILIB was built with PRIMO_RANDOMX=0; the app needs RandomX -- rebuild it with android/build_native_termux.sh without PRIMO_RANDOMX=0"
fi

# The packaged miner must be self-contained: every DT_NEEDED entry must be
# either bionic or staged alongside it in jniLibs. A Termux-linked binary
# (plain build_termux.sh output) passes the exists-check above but cannot
# start inside the app sandbox — catch it here instead of on-device.
BUNDLE_LIBS="libprimo.so"   # + every staged lib it needs, transitively (below)
if command -v readelf >/dev/null 2>&1; then
  MISSING_NEEDED=""
  # Walk the NEEDED closure: a staged lib can need another staged lib.
  queue="libprimo.so"
  while [ -n "$queue" ]; do
    cur=${queue%% *}; [ "$cur" = "$queue" ] && queue="" || queue=${queue#* }
    while read -r so; do
      case "$so" in
        libc.so|libm.so|libdl.so|liblog.so) ;;              # bionic
        *) case " $BUNDLE_LIBS $MISSING_NEEDED " in *" $so "*) continue ;; esac
           if [ -f "$(dirname "$JNILIB")/$so" ]; then
             BUNDLE_LIBS="$BUNDLE_LIBS $so"
             queue="${queue:+$queue }$so"
           else
             MISSING_NEEDED="$MISSING_NEEDED $so"
           fi ;;
      esac
    done < <(readelf -d "$(dirname "$JNILIB")/$cur" | sed -n 's/.*(NEEDED).*\[\(.*\)\].*/\1/p')
  done
  [ -z "$MISSING_NEEDED" ] || die "libprimo.so NEEDED deps not bionic/staged:$MISSING_NEEDED — build it with android/build_native_termux.sh (see header step 1)"
else
  say "readelf not found — skipping libprimo.so self-containedness check (pkg install binutils)"
fi

# kotlin-stdlib must be on the dex; locate the Termux copy.
KOTLIN_STDLIB=$(find "$PREFIX" -name 'kotlin-stdlib.jar' 2>/dev/null | head -1)
[ -n "$KOTLIN_STDLIB" ] || die "kotlin-stdlib.jar not found under \$PREFIX (pkg install kotlin)"

# --- android.jar (platform stub) --------------------------------------------
# The fetched stub is pinned by SHA-256 (checked on every build, cached copy
# included); it matched GitHub's own blob hash for the file in that repo
# (037c311e…, 2026-10-25). A jar you supply with ANDROID_JAR=… (e.g. from
# your own SDK, which differs byte-wise) is yours to vouch for and not checked
# — unless the file was missing and this script downloaded it there.
ANDROID_JAR_SHA256=4fade8d5e04130bd8ccd74d5fec6c86b01ad75c3ee877ccc5d660255c4c78646
jar_sha() { sha256sum "$1" | cut -d' ' -f1; }
if [ ! -f "$ANDROID_JAR" ]; then
  say "fetching android.jar API $API (one-time)…"
  mkdir -p "$(dirname "$ANDROID_JAR")"
  URL="https://raw.githubusercontent.com/Sable/android-platforms/master/android-$API/android.jar"
  # Into a temp file, verified BEFORE it takes the real name: a rejected
  # download left at a custom ANDROID_JAR path would otherwise pass on the
  # next run as "the caller's own jar".
  part="$ANDROID_JAR.part.$$"
  curl -fSL "$URL" -o "$part" || { rm -f "$part"; die "could not download android.jar — set ANDROID_JAR=/path/to/android.jar"; }
  got=$(jar_sha "$part")
  [ "$got" = "$ANDROID_JAR_SHA256" ] || { rm -f "$part"; die "downloaded android.jar SHA-256 is $got, expected $ANDROID_JAR_SHA256"; }
  mv "$part" "$ANDROID_JAR"
fi
# The cache's copy is re-checked every build; a jar that already sat at a
# custom ANDROID_JAR path is the caller's.
if [ "$ANDROID_JAR" = "$SDK_CACHE/android-$API/android.jar" ]; then
  got=$(jar_sha "$ANDROID_JAR")
  [ "$got" = "$ANDROID_JAR_SHA256" ] || \
    die "android.jar SHA-256 is $got, expected $ANDROID_JAR_SHA256 — delete $ANDROID_JAR to re-download"
fi

# --- clean -------------------------------------------------------------------
rm -rf "$OUT"
mkdir -p "$GEN" "$CLASSES" "$OUT/apk"

# --- 1. resources: compile + link (emits R.java + a resources-only APK) ------
say "aapt2: compiling resources"
aapt2 compile --dir "$APP/res" -o "$OUT/res.zip"

say "aapt2: linking"
aapt2 link \
  -I "$ANDROID_JAR" \
  --manifest "$APP/AndroidManifest.xml" \
  --java "$GEN" \
  --min-sdk-version 24 \
  --target-sdk-version "$API" \
  -o "$OUT/base.apk" \
  "$OUT/res.zip"

# --- 2. compile R.java (javac) + Kotlin sources (kotlinc) --------------------
# NB: Termux's default JDK is 21 and d8 (build-tools 33) only fully supports
# Java 11 bytecode (class 55), so pin both compilers to 11.
say "javac: R.java"
# Arrays, not $(find ...): file lists survive paths with spaces.
mapfile -d '' JAVA_SRCS < <(find "$GEN" -name '*.java' -print0)
javac --release 11 -d "$CLASSES" -classpath "$ANDROID_JAR" "${JAVA_SRCS[@]}"

say "kotlinc: app sources"
mapfile -d '' KT_SRCS < <(find "$APP/kotlin" -name '*.kt' -print0)
kotlinc \
  -classpath "$ANDROID_JAR:$CLASSES" \
  -d "$CLASSES" \
  -jvm-target 11 \
  "${KT_SRCS[@]}"

# --- 3. dex (d8) -------------------------------------------------------------
say "d8: classes -> dex"
mapfile -d '' CLASS_FILES < <(find "$CLASSES" -name '*.class' -print0)
d8 --min-api 24 --lib "$ANDROID_JAR" --output "$OUT/apk" \
  "$KOTLIN_STDLIB" \
  "${CLASS_FILES[@]}"

# --- 4. assemble APK: base resources + dex + native libs ---------------------
say "assembling apk"
cp "$OUT/base.apk" "$OUT/unsigned.apk"
( cd "$OUT/apk" && zip -q "$OUT/unsigned.apk" classes.dex )
# Bundle libprimo.so and the staged libs it NEEDs (e.g. libc++_shared.so) --
# not every *.so in jniLibs: a stale lib left there by an older build used to
# ship too. Without readelf the NEEDED list is unknown: bundle them all, as
# before. Must be named lib*.so to be APK-packageable.
JNILIB_DIR="$APP/jniLibs/arm64-v8a"
mkdir -p "$OUT/lib/arm64-v8a"
rm -f "$OUT/lib/arm64-v8a/"*.so
if command -v readelf >/dev/null 2>&1; then
  for so in $BUNDLE_LIBS; do cp "$JNILIB_DIR/$so" "$OUT/lib/arm64-v8a/"; done
else
  cp "$JNILIB_DIR"/*.so "$OUT/lib/arm64-v8a/"
fi
( cd "$OUT" && zip -q "$OUT/unsigned.apk" lib/arm64-v8a/*.so )

# License texts ride inside the APK (assets/licenses/) — the APK is a binary
# distribution of the GPL-3.0 miner plus every third-party component NOTICE
# lists (RandomX, curl, Jansson, Mbed TLS, the LLVM runtime, Kotlin stdlib,
# Material icons), so the texts must accompany it. The first-launch
# disclaimer points here. LICENSES/ holds one text per license; add new
# components there and to NOTICE, not here.
say "bundling license texts"
ROOT="$HERE/.."
rm -rf "$OUT/assets/licenses"
mkdir -p "$OUT/assets/licenses"
cp "$ROOT/LICENSE"                        "$OUT/assets/licenses/LICENSE-GPL-3.0.txt"
cp "$ROOT/NOTICE"                         "$OUT/assets/licenses/NOTICE.txt"
cp "$ROOT"/LICENSES/*.txt                 "$OUT/assets/licenses/"
( cd "$OUT" && zip -q "$OUT/unsigned.apk" assets/licenses/* )

# --- 5. align + sign ---------------------------------------------------------
# Release signing: set PRIMO_KEYSTORE (path to the RELEASE .jks) and
# PRIMO_KS_PASS (store+key password); optional PRIMO_KS_ALIAS (default
# "primolab"). The release key is the app's identity — updates only install
# over an APK signed with the SAME key. Never regenerate it; keep off-device
# backups. Unset = debug keystore, auto-generated, exactly as before.
if [ -n "${PRIMO_KEYSTORE:-}" ]; then
  [ -f "$PRIMO_KEYSTORE" ] || die "PRIMO_KEYSTORE not found: $PRIMO_KEYSTORE"
  [ -n "${PRIMO_KS_PASS:-}" ] || die "PRIMO_KS_PASS not set (release keystore password)"
  KEYSTORE="$PRIMO_KEYSTORE"
  KS_PASS="$PRIMO_KS_PASS"
  KS_ALIAS="${PRIMO_KS_ALIAS:-primolab}"
  SIGNED_NAME="primo-arm-miner-release.apk"
  say "RELEASE signing with $KEYSTORE (alias $KS_ALIAS)"
else
  KEYSTORE="$SDK_CACHE/debug.keystore"
  KS_PASS="android"
  KS_ALIAS="androiddebugkey"
  SIGNED_NAME="primo-arm-miner.apk"
  if [ ! -f "$KEYSTORE" ]; then
    say "generating debug keystore"
    mkdir -p "$SDK_CACHE"   # absent when ANDROID_JAR points elsewhere
    keytool -genkeypair -keystore "$KEYSTORE" -storepass android -keypass android \
      -alias androiddebugkey -keyalg RSA -keysize 2048 -validity 10000 \
      -dname "CN=Primo Debug,O=PrimoLab,C=US"
  fi
fi

say "zipalign"
zipalign -f -p 4 "$OUT/unsigned.apk" "$OUT/aligned.apk"

say "apksigner"
# env: form keeps the password out of the process command line (visible to
# every local process via /proc/*/cmdline with pass: form).
export KS_PASS
apksigner sign \
  --ks "$KEYSTORE" --ks-pass env:KS_PASS --key-pass env:KS_PASS \
  --ks-key-alias "$KS_ALIAS" \
  --out "$OUT/$SIGNED_NAME" "$OUT/aligned.apk"

say "done -> $OUT/$SIGNED_NAME"
apksigner verify --print-certs "$OUT/$SIGNED_NAME" | grep -i 'SHA-256 digest' || true
apksigner verify "$OUT/$SIGNED_NAME" >/dev/null && say "signature OK"
