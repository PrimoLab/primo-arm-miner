#!/data/data/com.termux/files/usr/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 PrimoLab (primolab.dev)
# Part of Primo ARM Miner. Additional terms under section 7 of the GNU GPL
# version 3 apply to this file: see the NOTICE file.

#
# Build minimal STATIC libjansson + mbedTLS + libcurl on an Android phone
# (Termux) so the miner can be relinked into a self-contained binary for the
# APK. The Termux .so builds drag in libcurl's whole shared tree
# (libcrypto.so.3 etc., ~8 MB, versioned SONAMEs that can't be packaged in an
# APK). Static avoids all of that. TLS comes from a static mbedTLS (small,
# cross-friendly) so stratum+ssl:// pools work in-app; NOT OpenSSL — the
# no-OpenSSL rule stands, and no CA bundle is needed because the miner does
# not verify pool certificates (self-signed everywhere; see INTERNALS.md).
#
# Output: static archives + headers under $SDEPS (default ~/primo-sdeps).
#   $SDEPS/lib/libcurl.a libjansson.a libmbedtls.a libmbedx509.a libmbedcrypto.a
set -euo pipefail

SDEPS="${SDEPS:-$HOME/primo-sdeps}"
SRC="${SRC:-$HOME/primo-sdeps-src}"
JANSSON_VER="${JANSSON_VER:-2.14}"
CURL_VER="${CURL_VER:-8.11.1}"
MBEDTLS_VER="${MBEDTLS_VER:-3.6.2}"
JOBS="$(nproc 2>/dev/null || echo 4)"

# SHA-256 of each source tarball, pinned for the default versions above and
# checked before every extract (fresh download or cached copy alike), so a
# swapped, truncated or tampered tarball stops the build instead of being
# linked into the APK. Checked 2026-10-25 against sources other than the
# download itself: jansson = good GPG signature from its maintainer (key
# B5D6953E6D5059ED7ADA0F2FD3657D24D058434C); mbedTLS = the SHA-256 in its
# release notes; curl = identical to Debian's archived upstream tarball
# (snapshot.debian.org, curl 8.11.1-1). Overriding a version needs its hash
# too: JANSSON_SHA256 / CURL_SHA256 / MBEDTLS_SHA256.
pinned() { [ "$1" = "$2" ] && echo "$3" || echo ""; }
JANSSON_SHA256="${JANSSON_SHA256:-$(pinned "$JANSSON_VER" 2.14 5798d010e41cf8d76b66236cfb2f2543c8d082181d16bc3085ab49538d4b9929)}"
CURL_SHA256="${CURL_SHA256:-$(pinned "$CURL_VER" 8.11.1 a889ac9dbba3644271bd9d1302b5c22a088893719b72be3487bc3d401e5c4e80)}"
MBEDTLS_SHA256="${MBEDTLS_SHA256:-$(pinned "$MBEDTLS_VER" 3.6.2 8b54fb9bcf4d5a7078028e0520acddefb7900b3e66fec7f7175bb5b7d85ccdca)}"

say() { printf '\033[1;32m==>\033[0m %s\n' "$*"; }

# verify <file> <expected sha256> <name of the override variable>
verify() {
  [ -n "$2" ] || { echo "ERROR: no pinned SHA-256 for $1 — set $3 to its SHA-256 (from a source you trust)" >&2; exit 1; }
  local got; got=$(sha256sum "$1" | cut -d' ' -f1)
  [ "$got" = "$2" ] || { echo "ERROR: $1 SHA-256 is $got, expected $2 — delete it to re-download, or check its source" >&2; exit 1; }
}
mkdir -p "$SDEPS" "$SRC"

# A cached library is reused only when it is the version asked for: keyed on
# presence alone, a version bump (and its new pinned hash) was ignored with a
# warm cache. Read back from what the build installed: the pkg-config files
# (jansson, curl) and mbedTLS's version header.
pc_version() { sed -n 's/^Version: *//p' "$SDEPS/lib/pkgconfig/$1.pc" 2>/dev/null; }
mbedtls_version() {
  sed -n 's/^#define MBEDTLS_VERSION_STRING *"\(.*\)"/\1/p' "$SDEPS/include/mbedtls/build_info.h" 2>/dev/null
}

# --- jansson (static) --------------------------------------------------------
if [ ! -f "$SDEPS/lib/libjansson.a" ] || [ "$(pc_version jansson)" != "$JANSSON_VER" ]; then
  say "building jansson $JANSSON_VER (static)"
  cd "$SRC"
  [ -f "jansson-$JANSSON_VER.tar.gz" ] || \
    wget -q "https://github.com/akheron/jansson/releases/download/v$JANSSON_VER/jansson-$JANSSON_VER.tar.gz"
  verify "jansson-$JANSSON_VER.tar.gz" "$JANSSON_SHA256" JANSSON_SHA256
  rm -rf "jansson-$JANSSON_VER"; tar xf "jansson-$JANSSON_VER.tar.gz"
  cd "jansson-$JANSSON_VER"
  ./configure --prefix="$SDEPS" --enable-static --disable-shared >/dev/null
  make -j"$JOBS" >/dev/null && make install >/dev/null
fi

# --- mbedTLS (static) ---------------------------------------------------------
if [ ! -f "$SDEPS/lib/libmbedtls.a" ] || [ "$(mbedtls_version)" != "$MBEDTLS_VER" ]; then
  say "building mbedTLS $MBEDTLS_VER (static)"
  command -v cmake >/dev/null 2>&1 || { echo "ERROR: cmake needed for mbedTLS (pkg install cmake)" >&2; exit 1; }
  command -v wget  >/dev/null 2>&1 || { echo "ERROR: wget needed to fetch source tarballs (pkg install wget)" >&2; exit 1; }
  cd "$SRC"
  [ -f "mbedtls-$MBEDTLS_VER.tar.bz2" ] || \
    wget -q "https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-$MBEDTLS_VER/mbedtls-$MBEDTLS_VER.tar.bz2"
  verify "mbedtls-$MBEDTLS_VER.tar.bz2" "$MBEDTLS_SHA256" MBEDTLS_SHA256
  rm -rf "mbedtls-$MBEDTLS_VER"; tar xf "mbedtls-$MBEDTLS_VER.tar.bz2"
  cd "mbedtls-$MBEDTLS_VER"
  # MBEDTLS_FATAL_WARNINGS=Off: 3.6.2 -Werror trips clang>=21's new
  # -Wunterminated-string-initialization on the (deliberately unterminated,
  # explicit-length) TLS 1.3 label arrays in ssl_tls13_keys.c.
  cmake -S . -B build -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_INSTALL_PREFIX="$SDEPS" \
    -DENABLE_TESTING=Off -DENABLE_PROGRAMS=Off \
    -DMBEDTLS_FATAL_WARNINGS=Off \
    -DUSE_SHARED_MBEDTLS_LIBRARY=Off -DUSE_STATIC_MBEDTLS_LIBRARY=On >/dev/null
  cmake --build build -j"$JOBS" >/dev/null
  cmake --install build >/dev/null
fi

# --- curl (static, mbedTLS, no http2/ssh/ldap) --------------------------------
# Rebuild an existing TCP-only libcurl.a from before the TLS change: the .pc
# records mbedtls in Libs.private only when curl was configured with it.
if [ ! -f "$SDEPS/lib/libcurl.a" ] || [ "$(pc_version libcurl)" != "$CURL_VER" ] || \
   ! grep -q mbedtls "$SDEPS/lib/pkgconfig/libcurl.pc" 2>/dev/null; then
  say "building curl $CURL_VER (static, mbedTLS)"
  cd "$SRC"
  [ -f "curl-$CURL_VER.tar.gz" ] || \
    wget -q "https://curl.se/download/curl-$CURL_VER.tar.gz"
  verify "curl-$CURL_VER.tar.gz" "$CURL_SHA256" CURL_SHA256
  rm -rf "curl-$CURL_VER"; tar xf "curl-$CURL_VER.tar.gz"
  cd "curl-$CURL_VER"
  # --with-mbedtls IS the TLS backend selector; do NOT also pass --without-ssl
  # (curl's configure rejects the pair as conflicting).
  ./configure --prefix="$SDEPS" \
    --enable-static --disable-shared \
    --without-gnutls --with-mbedtls="$SDEPS" \
    --without-ca-bundle --without-ca-path \
    --without-nghttp2 --without-ngtcp2 --without-libssh2 --without-librtmp \
    --without-brotli --without-zstd --without-zlib \
    --without-libidn2 --without-libpsl \
    --disable-ldap --disable-ldaps --disable-rtsp --disable-dict \
    --disable-telnet --disable-tftp --disable-pop3 --disable-imap \
    --disable-smtp --disable-gopher --disable-mqtt --disable-smb \
    --disable-manual --disable-docs >/dev/null
  make -j"$JOBS" >/dev/null && make install >/dev/null
fi

say "done:"
ls -l "$SDEPS/lib/libcurl.a" "$SDEPS/lib/libjansson.a" \
      "$SDEPS/lib/libmbedtls.a" "$SDEPS/lib/libmbedx509.a" "$SDEPS/lib/libmbedcrypto.a"
