# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 PrimoLab (primolab.dev)
# Part of Primo ARM Miner. Additional terms under section 7 of the GNU GPL
# version 3 apply to this file: see the NOTICE file.

# Default to clang-16, matching the Makefile (`ifeq ($(origin CC), default)`).
# Must run before project() — that's what triggers compiler detection/caching.
# A user-supplied `-DCMAKE_C_COMPILER=...`/`-DCMAKE_CXX_COMPILER=...` already
# populates the cache before this script runs, so the NOT-DEFINED guards below
# only fire on the "nothing specified" default path; without them, CMake picks
# whatever `cc`/`c++` resolves to on $PATH. That now WORKS (GCC builds the
# project since the compound-literal fix in clhash_native.h) but is slower, so
# clang is still preferred when available.
# Mirrors the Makefile: prefer clang-16, else the newest clang present, else
# let CMake pick the system compiler. GCC now builds this project (the one
# Clang-only vector-literal initializer in clhash_native.h was fixed), and the
# linker is probed rather than assumed (see PRIMO_LINKER below -- a blanket
# -fuse-ld=lld used to compile the whole tree and then die at the final LTO
# link on any compiler that cannot resolve `ld.lld`), so the fallback really
# does produce a working miner -- just a slower one (GCC 12 measured -14.3% on
# Verus/A76). It is a portability path, not a release path.
if(NOT DEFINED CMAKE_C_COMPILER)
    find_program(PRIMO_CC NAMES clang-16 clang-22 clang-21 clang-20 clang-19 clang-18 clang-17 clang)
    if(PRIMO_CC)
        set(CMAKE_C_COMPILER ${PRIMO_CC} CACHE STRING "C compiler")
    endif()
endif()
if(NOT DEFINED CMAKE_CXX_COMPILER)
    find_program(PRIMO_CXX NAMES clang++-16 clang++-22 clang++-21 clang++-20 clang++-19 clang++-18 clang++-17 clang++)
    if(PRIMO_CXX)
        set(CMAKE_CXX_COMPILER ${PRIMO_CXX} CACHE STRING "C++ compiler")
    endif()
endif()

cmake_minimum_required(VERSION 3.13)   # target_link_options
project(primo-arm-miner VERSION 1.1.1 LANGUAGES C CXX ASM)

set(CMAKE_C_STANDARD 11)
set(CMAKE_CXX_STANDARD 14)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS ON)
set(CMAKE_CXX_EXTENSIONS ON)
# Linker selection -- mirrors the Makefile's PRIMO_LLD_OK probe (Makefile:34-45).
# lld is what release builds use, but the driver has to be able to FIND it:
# Debian ships lld under a VERSIONED name (ld.lld-16 only), so `-fuse-ld=lld`
# is fine for the clang whose version matches and a hard error ("invalid linker
# name" for another clang, "cannot find 'ld'" for GCC) everywhere else. This
# file mirrored the Makefile's compiler auto-detect but not its probe, so
# `./build.sh` on a clang-19-only or GCC-only box compiled everything and then
# failed at the final LTO link. Probe once, with the compiler actually selected
# above -- one trivial link is far cheaper than a failed build.
#
# An explicit -DPRIMO_LINKER=<name> from the caller still wins, including an
# explicitly empty -DPRIMO_LINKER= meaning "compiler default"; build.sh passes
# $PRIMO_LINKER through whenever it is set in the environment. On a re-configure
# the cache entry is already DEFINED, so the probe runs once per build dir.
if(DEFINED PRIMO_LINKER)
    set(PRIMO_LINKER_DEFAULT "${PRIMO_LINKER}")
    set(PRIMO_LINKER_ORIGIN "caller-specified or cached")
else()
    include(CheckCSourceCompiles)
    # Set both: CMAKE_REQUIRED_LINK_OPTIONS is the documented spelling (CMake
    # 3.14+), CMAKE_REQUIRED_FLAGS reaches the try_compile link line on older
    # CMake, where the former would be silently ignored and the probe would
    # wrongly succeed.
    set(CMAKE_REQUIRED_FLAGS "-fuse-ld=lld")
    set(CMAKE_REQUIRED_LINK_OPTIONS "-fuse-ld=lld")
    check_c_source_compiles("int main(void){return 0;}" PRIMO_LLD_OK)
    unset(CMAKE_REQUIRED_FLAGS)
    unset(CMAKE_REQUIRED_LINK_OPTIONS)
    if(PRIMO_LLD_OK)
        set(PRIMO_LINKER_DEFAULT "lld")
    else()
        set(PRIMO_LINKER_DEFAULT "")
    endif()
    set(PRIMO_LINKER_ORIGIN "probed")
endif()
set(PRIMO_LINKER "${PRIMO_LINKER_DEFAULT}" CACHE STRING "Linker driver name for -fuse-ld=<name>; set empty to use the compiler default")
if(PRIMO_LINKER)
    message(STATUS "primo: linking with -fuse-ld=${PRIMO_LINKER} (${PRIMO_LINKER_ORIGIN})")
else()
    message(STATUS "primo: linking with the compiler's default linker, no -fuse-ld (${PRIMO_LINKER_ORIGIN})")
endif()

# Device profile selector — mirrors the Makefile's PROFILE variable. The CLHash
# hand-asm is now runtime-dispatched (both variants compiled in, selected per
# core — see clhash_native.h), so the profile no longer gates it; it only
# toggles the Cortex-A53 erratum workaround:
#   rk3588  (default) — adds -mfix-cortex-a53-835769 (harmless NOP elsewhere).
#   generic           — drops it (no real A53 core):
#                         cmake -DPRIMO_PROFILE=generic ..
# Both produce the same runtime-dispatched binary otherwise.
set(PRIMO_PROFILE "rk3588" CACHE STRING "Device profile: rk3588 or generic")

# Match the promoted ccminer baseline profile on this device.
# The validated winner tuned for A55/A53-style codegen, not the earlier A76 profile.
set(PRIMO_BASE_ARCH_FLAGS "-march=armv8-a+crypto -mtune=cortex-a53")
set(PRIMO_COMMON_FLAGS "-O3 -ffinite-loops -ffast-math -D_REENTRANT -falign-functions=16 -fomit-frame-pointer -fpic -pthread -flto -fno-stack-protector -flax-vector-conversions -Wall")
if(PRIMO_PROFILE STREQUAL "generic")
    # The CLHash hand-asm is no longer profile-gated: it is compiled into both
    # clhash_native.c (_asm) and clhash_native_noasm.c (_noasm) and selected
    # per-thread at runtime by core type (see clhash_native.h). Nothing to add.
elseif(PRIMO_PROFILE STREQUAL "rk3588")
    string(APPEND PRIMO_COMMON_FLAGS " -mfix-cortex-a53-835769")
else()
    message(FATAL_ERROR "Unknown PRIMO_PROFILE '${PRIMO_PROFILE}' (expected rk3588 or generic)")
endif()
set(PRIMO_C_ONLY_FLAGS "")
set(PRIMO_SCRYPT_NOSLP_FLAG "-fno-tree-slp-vectorize")
if(CMAKE_C_COMPILER_ID MATCHES "Clang")
    set(PRIMO_C_ONLY_FLAGS "-mllvm -enable-loop-distribute")
    set(PRIMO_SCRYPT_NOSLP_FLAG "-fno-slp-vectorize")
endif()
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} ${PRIMO_BASE_ARCH_FLAGS} ${PRIMO_COMMON_FLAGS} ${PRIMO_C_ONLY_FLAGS}")
set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} ${PRIMO_BASE_ARCH_FLAGS} ${PRIMO_COMMON_FLAGS} -funroll-loops")

# Find required libraries
find_package(CURL REQUIRED)
find_package(Threads REQUIRED)

# Find jansson (JSON library)
find_library(JANSSON_LIBRARY NAMES jansson)
find_path(JANSSON_INCLUDE_DIR jansson.h)

if(NOT JANSSON_LIBRARY OR NOT JANSSON_INCLUDE_DIR)
    message(FATAL_ERROR "jansson library not found. Install with: sudo apt-get install libjansson-dev")
endif()

# Include directories
include_directories(
    ${CMAKE_SOURCE_DIR}/include
    ${CMAKE_SOURCE_DIR}/src
    ${CURL_INCLUDE_DIRS}
    ${JANSSON_INCLUDE_DIR}
)

# Source files
set(SOURCES
    src/main.cpp
    src/config.cpp
    src/api.cpp
    src/miner.cpp
    src/dev_fee.cpp
    src/stratum.cpp
    src/stratum_state.cpp
    src/stratum_job.cpp
    src/stratum_rpc.cpp
    src/stratum_handshake.cpp
    src/stratum_session.cpp
    src/stratum_transport.cpp
    src/stratum_standard.cpp
    src/stratum_verus.cpp
    src/algorithm/verus.cpp
    src/algorithm/clhash_native.c
    src/algorithm/clhash_native_noasm.c
    src/algorithm/clhash_native_exact.c
    src/algorithm/clhash_native_v23.c
    src/algorithm/clhash_native_v23_exact.c
    src/algorithm/haraka_native.c
    src/algorithm/verus_selftest.c
    src/algorithm/cpu_features.c
    src/algorithm/sha256_neon.c
    src/algorithm/scrypt_neon.c
    src/algorithm/sha256_ce_asm.S
    src/algorithm/sha256_ce_asm_nopre.S
    src/algorithm/sha256_ce_asm_ref.S
    src/algorithm/scrypt_blockmix_asm.S
    src/utils/log.cpp
    src/utils/dns_fallback.c
)

# RandomX (Monero). The vendored library builds through its OWN CMakeLists so
# our -ffast-math never touches its consensus-critical IEEE-754 code (wrong
# rounding = wrong hashes). CMAKE_C/CXX_FLAGS are inherited by add_subdirectory,
# so we blank our aggressive flags for the descent and restore them after — the
# subdir gets a clean -O3 (Release) + its own -march=armv8-a+crypto.
# -DPRIMO_RANDOMX=0 opts out and drops the algorithm.
option(PRIMO_RANDOMX "Build RandomX (Monero) support" ON)
# Release unless the caller chose: set for the whole project, not inside the
# RandomX block (the miner's own build type used to depend on PRIMO_RANDOMX).
if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()
if(PRIMO_RANDOMX)
    list(APPEND SOURCES
        src/algorithm/randomx_algo.cpp
        src/stratum_xmr.cpp
    )
    set(_primo_saved_c_flags "${CMAKE_C_FLAGS}")
    set(_primo_saved_cxx_flags "${CMAKE_CXX_FLAGS}")
    set(CMAKE_C_FLAGS "${PRIMO_BASE_ARCH_FLAGS}")
    set(CMAKE_CXX_FLAGS "${PRIMO_BASE_ARCH_FLAGS}")
    add_subdirectory(third_party/RandomX EXCLUDE_FROM_ALL)
    set(CMAKE_C_FLAGS "${_primo_saved_c_flags}")
    set(CMAKE_CXX_FLAGS "${_primo_saved_cxx_flags}")
endif()

# Apple Silicon: the 64-lane VerusHash scheduler (verus_lanes.cpp). Not built
# for Linux/Android, whose Cortex cores measured slower with it.
if(APPLE)
    list(APPEND SOURCES src/algorithm/verus_lanes.cpp)
    set_source_files_properties(src/algorithm/verus_lanes.cpp
        PROPERTIES COMPILE_OPTIONS "-mtune=apple-m1;-Wno-unused-function")
endif()

# Executable
add_executable(primo-arm-miner ${SOURCES})

if(PRIMO_RANDOMX)
    target_compile_definitions(primo-arm-miner PRIVATE PRIMO_RANDOMX=1)
    target_include_directories(primo-arm-miner PRIVATE third_party/RandomX/src)
endif()

# Match Makefile behavior for per-file hot-path tuning.
set_source_files_properties(
    src/algorithm/scrypt_neon.c
    PROPERTIES COMPILE_OPTIONS "${PRIMO_SCRYPT_NOSLP_FLAG}"
)
set_source_files_properties(
    src/algorithm/clhash_native.c
    src/algorithm/clhash_native_noasm.c
    src/algorithm/clhash_native_exact.c
    src/algorithm/clhash_native_v23.c
    src/algorithm/clhash_native_v23_exact.c
    src/algorithm/haraka_native.c
    PROPERTIES COMPILE_OPTIONS "-fno-unroll-loops"
)

# Stack protection on the control plane only (see the Makefile's
# CONTROL_PLANE_SOURCES for the reasoning; miner.cpp stays out). Source options
# come after the global flags, so they override -fno-stack-protector.
set_source_files_properties(
    src/main.cpp src/config.cpp src/api.cpp src/dev_fee.cpp
    src/stratum.cpp src/stratum_state.cpp src/stratum_job.cpp src/stratum_rpc.cpp
    src/stratum_handshake.cpp src/stratum_transport.cpp src/stratum_session.cpp
    src/stratum_standard.cpp src/stratum_verus.cpp src/stratum_xmr.cpp
    src/utils/log.cpp src/utils/dns_fallback.c
    PROPERTIES COMPILE_OPTIONS "-fstack-protector-strong"
)

# Link libraries
target_link_libraries(primo-arm-miner
    ${CURL_LIBRARIES}
    ${JANSSON_LIBRARY}
    Threads::Threads
    m
)

if(PRIMO_RANDOMX)
    target_link_libraries(primo-arm-miner randomx)
endif()

# Match the promoted ccminer baseline linker shape.
# No PRIMO_LINKER = the compiler's default linker, which can be lld as well
# (as in the Makefile: then the hot-symbol ordering applies too; T32).
set(_primo_default_lld FALSE)
if(NOT PRIMO_LINKER)
    execute_process(COMMAND ${CMAKE_C_COMPILER} -Wl,--version
                    OUTPUT_VARIABLE _primo_ld_version ERROR_QUIET RESULT_VARIABLE _primo_ld_rc)
    string(REGEX MATCH "^[^\n]*" _primo_ld_first "${_primo_ld_version}")
    if(_primo_ld_first MATCHES "LLD")
        set(_primo_default_lld TRUE)
    endif()
endif()
if(PRIMO_LINKER OR _primo_default_lld)
    if(PRIMO_LINKER)
        target_link_options(primo-arm-miner PRIVATE "-flto" "-fuse-ld=${PRIMO_LINKER}")
        get_filename_component(_primo_linker_name "${PRIMO_LINKER}" NAME)
    else()
        target_link_options(primo-arm-miner PRIVATE "-flto")
        set(_primo_linker_name "lld")
    endif()
    # Pin the hot hashing code at a fixed, page-aligned place (lld only; see
    # src/hot-symbols.txt).
    # ELF lld only, by base name (lld, lld-16, ld.lld, ld.lld-16, or a path).
    if(NOT APPLE AND _primo_linker_name MATCHES "^(ld\\.)?lld(-[0-9]+)?$")
        target_link_options(primo-arm-miner PRIVATE
            "-Wl,--symbol-ordering-file=${CMAKE_CURRENT_SOURCE_DIR}/src/hot-symbols.txt"
            "-Wl,--no-warn-symbol-ordering")
        set_property(TARGET primo-arm-miner APPEND PROPERTY LINK_DEPENDS
            "${CMAKE_CURRENT_SOURCE_DIR}/src/hot-symbols.txt")
    endif()
else()
    target_link_options(primo-arm-miner PRIVATE "-flto")
endif()

# The LTO code generation level, as in the Makefile: the link line carries
# CMAKE_CXX_FLAGS (-O3), which made lld's LTO run at O3 where the Makefile
# build runs at lld's default O2. O3 there measured slower on Verus (RK3588,
# A76 -0.76%, A55 -1.81%, disjoint; 2026-11-09). The driver takes the LAST -O,
# and this comes after the compile flags on the link line.
target_link_options(primo-arm-miner PRIVATE "-O2")

# The full test suite's helper targets are kept outside the public repository
# and included when present (tests/suite.cmake).
include(tests/suite.cmake OPTIONAL)

# Installation
install(TARGETS primo-arm-miner DESTINATION bin)
