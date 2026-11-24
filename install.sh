#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 PrimoLab (primolab.dev)
# Part of Primo ARM Miner. Additional terms under section 7 of the GNU GPL
# version 3 apply to this file: see the NOTICE file.

# primo-arm-miner installer — Linux arm64 SBCs and Termux (Android).
#
#   curl -fsSL https://primolab.dev/install.sh | sh
#
# Downloads the latest release binary for this platform from primolab.dev
# (the canonical, forge-independent download host), verifies its SHA-256,
# installs runtime dependencies where a known package manager is available,
# and prints a mining quickstart. POSIX sh — no bash required (Termux ships
# bash, but minimal SBC images may not).
#
# Environment overrides:
#   PRIMO_BASE_URL      Download directory base (default below; mirrors)
#   PRIMO_INSTALL_DIR   Target directory for the binary
#   PRIMO_DOWNLOAD_URL  Full tarball URL (testing / one-off mirrors)
set -eu

PRIMO_BASE_URL="${PRIMO_BASE_URL:-https://primolab.dev/dl}"
BINARY="primo-arm-miner"

info() { printf '==> %s\n' "$*"; }
warn() { printf 'Warning: %s\n' "$*" >&2; }
die()  { printf 'Error: %s\n' "$*" >&2; exit 1; }

# ── Platform detection ───────────────────────────────────────────────────────

ARCH="$(uname -m)"
case "$ARCH" in
    aarch64|arm64) ;;
    armv7*|armv6*)
        die "32-bit ARM is not supported: primo-arm-miner is a 64-bit ARM (ARMv8) binary. A 64-bit OS on an ARMv8 CPU is required." ;;
    *)
        die "Unsupported architecture '$ARCH' — primo-arm-miner is ARM64-only." ;;
esac
# A 64-bit kernel can run a 32-bit userland (e.g. 32-bit Raspberry Pi OS with
# the default 64-bit kernel): uname says aarch64, but the arm64 binary cannot
# run there and the install would end in a misleading library error.
if command -v getconf >/dev/null 2>&1 && [ "$(getconf LONG_BIT 2>/dev/null)" = 32 ]; then
    die "This is a 32-bit OS on a 64-bit kernel: primo-arm-miner needs a 64-bit (arm64) OS."
fi

IS_TERMUX=0
if [ -n "${TERMUX_VERSION:-}" ]; then
    IS_TERMUX=1
else
    case "${PREFIX:-}" in
        */com.termux/*) IS_TERMUX=1 ;;
    esac
fi

# Crypto-extension sanity check (warn-only: some kernels hide the Features
# line for offline cores, and the miner re-checks properly at startup).
if [ -r /proc/cpuinfo ] && ! grep -iqw aes /proc/cpuinfo; then
    warn "/proc/cpuinfo does not list the 'aes' feature: Verus needs the ARMv8 crypto extensions (AES/PMULL) and will refuse to start without them; scrypt and SHA256d run without."
fi

if [ "$IS_TERMUX" = 1 ]; then
    ASSET="primo-arm-miner-android-arm64.tar.gz"
    DEFAULT_DIR="${PREFIX:-/data/data/com.termux/files/usr}/bin"
else
    ASSET="primo-arm-miner-linux-arm64.tar.gz"
    DEFAULT_DIR="/usr/local/bin"
fi
INSTALL_DIR="${PRIMO_INSTALL_DIR:-$DEFAULT_DIR}"
URL="${PRIMO_DOWNLOAD_URL:-$PRIMO_BASE_URL/$ASSET}"

# ── Runtime dependencies ─────────────────────────────────────────────────────

install_deps() {
    if [ "$IS_TERMUX" = 1 ]; then
        info "Installing runtime libraries (libcurl, libjansson)..."
        pkg install -y --no-upgrade libcurl libjansson \
            || warn "pkg install failed — if the miner won't start, run: pkg install libcurl libjansson"
        return
    fi

    if command -v apt-get >/dev/null 2>&1; then
        info "Installing runtime libraries via apt..."
        SUDO=""
        [ "$(id -u)" != 0 ] && command -v sudo >/dev/null 2>&1 && SUDO="sudo"
        $SUDO apt-get install -y libcurl4 libjansson4 \
            || warn "apt install failed — if the miner won't start, install libcurl4 and libjansson4 manually"
    else
        warn "No supported package manager found. The miner needs runtime libraries: libcurl and libjansson."
    fi
}

# ── Download and install ─────────────────────────────────────────────────────

TMPDIR_DL="$(mktemp -d)"
trap 'rm -rf "$TMPDIR_DL"' EXIT

info "Downloading $ASSET..."
info "  from: $URL"
# Enforce https for the default primolab.dev URL; explicit PRIMO_DOWNLOAD_URL
# or PRIMO_BASE_URL overrides (testing, local mirrors) are the user's own
# transport choice.
if [ -n "${PRIMO_DOWNLOAD_URL:-}" ] || [ "$PRIMO_BASE_URL" != "https://primolab.dev/dl" ]; then
    CURL_PROTO=""
else
    CURL_PROTO="--proto =https"
fi
# shellcheck disable=SC2086 # CURL_PROTO is intentionally word-split
curl -fL $CURL_PROTO --retry 3 -o "$TMPDIR_DL/$ASSET" "$URL" \
    || die "Download failed. Check the URL above (no release published yet?) or set PRIMO_DOWNLOAD_URL."

# Verify SHA-256. primolab.dev/dl always publishes a .sha256 next to the
# tarball, so for the default URL a missing checksum (or sha256sum) is an
# error, not something to install past; ad-hoc mirrors may lack one, and
# there it stays a warning.
if [ -z "${PRIMO_DOWNLOAD_URL:-}" ] && [ "$PRIMO_BASE_URL" = "https://primolab.dev/dl" ]; then
    CANONICAL_URL=1
else
    CANONICAL_URL=0
fi
unverified() {
    if [ "$CANONICAL_URL" = 1 ]; then
        die "$1 — refusing to install unverified from primolab.dev (retry later, or set PRIMO_DOWNLOAD_URL to install from elsewhere)."
    fi
    warn "$1 — skipping checksum verification."
}
if command -v sha256sum >/dev/null 2>&1; then
    # shellcheck disable=SC2086 # CURL_PROTO is intentionally word-split
    if curl -fsL $CURL_PROTO -o "$TMPDIR_DL/$ASSET.sha256" "$URL.sha256" 2>/dev/null; then
        EXPECTED="$(awk '{print $1}' "$TMPDIR_DL/$ASSET.sha256")"
        ACTUAL="$(sha256sum "$TMPDIR_DL/$ASSET" | awk '{print $1}')"
        [ "$EXPECTED" = "$ACTUAL" ] \
            || die "SHA-256 mismatch for $ASSET (expected $EXPECTED, got $ACTUAL) — refusing to install."
        info "SHA-256 verified."
    else
        unverified "No .sha256 could be fetched next to the download"
    fi
else
    unverified "sha256sum not found"
fi

tar -xzf "$TMPDIR_DL/$ASSET" -C "$TMPDIR_DL" || die "Failed to extract $ASSET"
[ -f "$TMPDIR_DL/$BINARY" ] || die "Archive did not contain the $BINARY binary"

install_deps

# Check the new binary runs BEFORE it replaces a working install.
"$TMPDIR_DL/$BINARY" --version >/dev/null 2>&1 \
    || die "The downloaded binary failed to run here — likely missing runtime libraries (see warnings above). Nothing was installed."

info "Installing to $INSTALL_DIR/$BINARY..."
if mkdir -p "$INSTALL_DIR" 2>/dev/null && [ -w "$INSTALL_DIR" ]; then
    install -m 755 "$TMPDIR_DL/$BINARY" "$INSTALL_DIR/$BINARY"
elif command -v sudo >/dev/null 2>&1; then
    sudo mkdir -p "$INSTALL_DIR"
    sudo install -m 755 "$TMPDIR_DL/$BINARY" "$INSTALL_DIR/$BINARY"
else
    INSTALL_DIR="$HOME/.local/bin"
    warn "No write access to the default location — installing to $INSTALL_DIR instead (make sure it is on your PATH)"
    mkdir -p "$INSTALL_DIR"
    install -m 755 "$TMPDIR_DL/$BINARY" "$INSTALL_DIR/$BINARY"
fi

"$INSTALL_DIR/$BINARY" --version >/dev/null 2>&1 \
    || die "Installed binary failed to run — likely missing runtime libraries (see warnings above)."

VERSION_LINE="$("$INSTALL_DIR/$BINARY" --version 2>/dev/null | head -1)"
info "Installed: $VERSION_LINE"

# ── Quickstart ───────────────────────────────────────────────────────────────

cat <<EOF

  Quickstart — mine Verus (replace the wallet address with yours):

    $BINARY -a verus -o stratum+tcp://pool.verus.io:9998 \\
        -u YOUR_VRSC_ADDRESS.worker -p x

  Other algorithms:  -a randomx (Monero)   -a scrypt (LTC+DOGE merged)
                     -a sha256d (Bitcoin)
  Benchmark:         $BINARY --benchmark
  Config file:       $BINARY -c config.json   (ccminer-compatible format;
                     see CONFIG_EXAMPLES.md in the release archive)
  Guides & docs:     https://primolab.dev

  Threads, big/LITTLE core pinning, and per-core optimizations are
  auto-detected — no tuning flags needed.
EOF
