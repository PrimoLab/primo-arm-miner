#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 PrimoLab (primolab.dev)
# Part of Primo ARM Miner. Additional terms under section 7 of the GNU GPL
# version 3 apply to this file: see the NOTICE file.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUILD_DIR="$SCRIPT_DIR/build"
ROOT_BINARY="$SCRIPT_DIR/primo-arm-miner"
CMAKE_BIN="${CMAKE:-cmake}"

rm -rf "$BUILD_DIR"
mkdir -p "$BUILD_DIR"

cmake_args=(
    -S "$SCRIPT_DIR"
    -B "$BUILD_DIR"
    -DCMAKE_BUILD_TYPE=Release
)

if [[ -n "${CC:-}" ]]; then
    cmake_args+=("-DCMAKE_C_COMPILER=$CC")
fi

if [[ -n "${CXX:-}" ]]; then
    cmake_args+=("-DCMAKE_CXX_COMPILER=$CXX")
fi

if [[ "${PRIMO_LINKER+x}" == "x" ]]; then
    cmake_args+=("-DPRIMO_LINKER=$PRIMO_LINKER")
fi

# Same switch as the Makefile: PRIMO_RANDOMX=0 ./build.sh builds without RandomX.
if [[ -n "${PRIMO_RANDOMX:-}" ]]; then
    if [[ "$PRIMO_RANDOMX" == 0 ]]; then
        cmake_args+=("-DPRIMO_RANDOMX=OFF")
    else
        cmake_args+=("-DPRIMO_RANDOMX=ON")
    fi
fi

"$CMAKE_BIN" "${cmake_args[@]}"

NPROC="$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || getconf _NPROCESSORS_ONLN 2>/dev/null || echo 1)"
"$CMAKE_BIN" --build "$BUILD_DIR" -j"$NPROC"

install -m 755 "$BUILD_DIR/primo-arm-miner" "$ROOT_BINARY"

echo "Build complete! Binary: $ROOT_BINARY"
echo "Size: $(ls -lh "$ROOT_BINARY" | awk '{print $5}')"
