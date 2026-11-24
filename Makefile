# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 PrimoLab (primolab.dev)
# Part of Primo ARM Miner. Additional terms under section 7 of the GNU GPL
# version 3 apply to this file: see the NOTICE file.

# Primo ARM Miner Makefile

# Compiler selection. clang-16 is the VALIDATED toolchain and stays the default
# wherever it exists. When it does not — the normal case on a current distro —
# fall back to the newest clang on PATH, then to the system cc/c++, so `make`
# works out of the box instead of dying with "clang-16: command not found".
#
# Other compilers are supported, not recommended: every one measured so far is
# slower on the Verus hot loop (RK3588, 4T, API-sampled): clang 21 -2.3% on
# A76, GCC 12 **-14.3% on A76 and -11.1% on A55**. GCC is a portability
# fallback that passes the whole test harness, NOT a performance option — do
# not "simplify" a release build onto it. Pass CC=/CXX= to choose explicitly.
ifeq ($(origin CC), default)
CC := $(firstword $(foreach c,clang-16 clang-22 clang-21 clang-20 clang-19 clang-18 clang-17 clang cc,$(if $(shell command -v $(c) 2>/dev/null),$(c))))
endif

ifeq ($(origin CXX), default)
CXX := $(firstword $(foreach c,clang++-16 clang++-22 clang++-21 clang++-20 clang++-19 clang++-18 clang++-17 clang++ c++,$(if $(shell command -v $(c) 2>/dev/null),$(c))))
endif

CC_VERSION_LINE := $(shell $(CC) --version 2>/dev/null | head -1 | tr '[:upper:]' '[:lower:]')
CC_IS_CLANG := $(findstring clang,$(CC_VERSION_LINE))

# On stderr: stdout carries print-objects / print-toolchain output to scripts.
ifeq ($(findstring clang version 16,$(CC_VERSION_LINE)),)
$(shell printf '%s\n' 'primo: building with $(CC) -- clang-16 is the validated/fastest toolchain here' >&2)
endif

# lld is the default linker for clang builds (what release builds use). GCC
# needs the driver to find `ld.lld` under exactly that name, and Debian ships
# it versioned (ld.lld-16 only), so a blanket -fuse-ld=lld breaks non-clang
# builds. Default it per compiler instead of making the user discover
# PRIMO_LINKER= for themselves. An explicit PRIMO_LINKER=... still wins.
ifneq ($(CC_IS_CLANG),)
# ...and only if this clang can actually find it: Debian ships lld under a
# VERSIONED name (ld.lld-16), so `-fuse-ld=lld` is fine for the clang whose
# version matches and a hard error ("invalid linker name") for any other.
# One trivial link probe per make invocation is cheaper than a failed build.
PRIMO_LLD_OK := $(shell printf 'int main(void){return 0;}' | $(CC) -fuse-ld=lld -x c - -o /dev/null >/dev/null 2>&1 && echo yes)
ifeq ($(PRIMO_LLD_OK),yes)
PRIMO_LINKER ?= lld
else
PRIMO_LINKER ?=
endif
else
PRIMO_LINKER ?=
endif

# Device profile selector. The CLHash hand-asm is now runtime-dispatched
# (compiled into both _asm/_noasm variants and selected per core — see
# clhash_native.h), so the profile NO LONGER gates the asm. It only toggles the
# Cortex-A53 erratum workaround:
#   rk3588  (default) — adds -mfix-cortex-a53-835769 (a harmless NOP elsewhere).
#   generic           — drops it (phones/SBCs with no real A53 core):
#                         make PROFILE=generic
# Both produce the same runtime-dispatched binary otherwise; -mtune=cortex-a53
# is kept in both (it generalises better than -mtune=native even on the A76).
# PRIMO_A53_ERRATA=0/1 toggles the erratum independently of PROFILE.
PROFILE ?= rk3588

COMMON_CPPFLAGS = -flax-vector-conversions -I./include -I./src
DEPFLAGS = -MMD -MP
COMMON_OPT_FLAGS = -O3 -ffinite-loops -ffast-math
COMMON_OPT_FLAGS += -D_REENTRANT
COMMON_OPT_FLAGS += -falign-functions=16 -fomit-frame-pointer -fpic
COMMON_OPT_FLAGS += -pthread -flto -fno-stack-protector -Wall

# --- Build-flag overrides -----------------------------------------------------
# Packaging scripts and A/B experiments change flags from the make command line
# or the environment, never by editing this file. Unset, each one leaves the
# measured default in place:
#   PRIMO_MARCH, PRIMO_MTUNE          the -march= and -mtune= values. Keep the
#                                     default at armv8-a: armv8.2-a brings LSE
#                                     atomics (SIGILL on ARMv8.0 cores).
#   PRIMO_ARCH_FLAGS_OVERRIDE         the whole target-flag string (experiments)
#   PRIMO_EXTRA_{CPP,C,CXX,LD}FLAGS   appended to that flag set
#   PRIMO_LDLIBS_OVERRIDE             the library list, in place of the default
PRIMO_MARCH ?= armv8-a+crypto
PRIMO_MTUNE ?= cortex-a53
BASE_ARCH_FLAGS = $(or $(strip $(PRIMO_ARCH_FLAGS_OVERRIDE)),-march=$(PRIMO_MARCH) -mtune=$(PRIMO_MTUNE))

ifeq ($(PROFILE),generic)
# Portable profile for non-A76 SBCs. The CLHash hand-asm is no longer gated by
# the profile: it is compiled into BOTH builds (clhash_native.c = _asm,
# clhash_native_noasm.c = _noasm) and selected per-thread at runtime by core
# type (see clhash_native.h), so one binary is optimal on every core. The a53
# tune is kept on purpose (bench data: conservative -mtune=cortex-a53
# generalises better than -mtune=native even on the A76). The a53 errata
# workaround is dropped here (not an A53).
else
# Match the promoted ccminer baseline profile on this device.
# The validated winner tuned for A55/A53-style codegen, not the earlier A76 profile.
# A53 erratum 835769 workaround. On by default for the rk3588 SBC profile;
# Android/phone builds (no real A53) pass PRIMO_A53_ERRATA=0 to drop the NOP
# overhead without losing the rk3588 A76 asm helpers (which help even on the
# Mongoose M4 — so phones keep this profile rather than switching to generic).
ifneq ($(PRIMO_A53_ERRATA),0)
COMMON_OPT_FLAGS += -mfix-cortex-a53-835769
endif
endif

PRIMO_CPPFLAGS = $(COMMON_CPPFLAGS) $(PRIMO_EXTRA_CPPFLAGS)
PRIMO_CFLAGS = $(BASE_ARCH_FLAGS) $(COMMON_OPT_FLAGS) -std=gnu11 $(PRIMO_EXTRA_CFLAGS)
PRIMO_CXXFLAGS = $(BASE_ARCH_FLAGS) $(COMMON_OPT_FLAGS) -funroll-loops -std=c++14 $(PRIMO_EXTRA_CXXFLAGS)
PRIMO_LDFLAGS = -flto -pthread $(PRIMO_EXTRA_LDFLAGS)
PRIMO_LDLIBS = $(or $(strip $(PRIMO_LDLIBS_OVERRIDE)),-lcurl -ljansson -lm)

# --- RandomX (Monero) — vendored reference library (third_party/RandomX) -----
# Built via its own CMake with ITS OWN conservative flags, NOT ours:
#  - our -ffast-math would MISCOMPILE it (RandomX floating point is
#    consensus-critical IEEE-754; wrong rounding = wrong hashes),
#  - never ARCH=native (armv8.2 LSE = SIGILL on ARMv8.0 — the Termux lesson).
# Its default aarch64 build is exactly our baseline (-march=armv8-a+crypto,
# hardware AES selected at runtime). PRIMO_RANDOMX=0 builds the miner without
# RandomX (drops the cmake build dependency).
PRIMO_RANDOMX ?= 1
RANDOMX_DIR = third_party/RandomX
RANDOMX_BUILD_DIR = $(RANDOMX_DIR)/build
RANDOMX_LIB = $(RANDOMX_BUILD_DIR)/librandomx.a
ifneq ($(PRIMO_RANDOMX),0)
PRIMO_CPPFLAGS += -DPRIMO_RANDOMX=1 -I$(RANDOMX_DIR)/src
RANDOMX_LINK = $(RANDOMX_LIB)
else
RANDOMX_LINK =
endif

ifneq ($(CC_IS_CLANG),)
PRIMO_CFLAGS += -mllvm -enable-loop-distribute
SCRYPT_NOSLP_FLAG = -fno-slp-vectorize
else
SCRYPT_NOSLP_FLAG = -fno-tree-slp-vectorize
endif

ifneq ($(strip $(PRIMO_LINKER)),)
PRIMO_LDFLAGS += -fuse-ld=$(PRIMO_LINKER)
endif

# Pin the hot hashing code at a fixed, page-aligned place (see
# src/hot-symbols.txt). ELF lld only, recognised by its base name: "lld",
# "lld-16", "ld.lld", "ld.lld-16" or an absolute path to one (build_termux.sh
# passes $CLANG_PREFIX/bin/ld.lld). Another linker, or macOS, keeps the
# default layout.
HOT_SYMBOLS = src/hot-symbols.txt
# PRIMO_LINKER empty = the compiler's default linker, which can be lld too
# (a clang built with CLANG_DEFAULT_LINKER=lld): ask it, so the ordering is
# applied whenever the link is lld (T32 checks the binary, whatever the flag).
PRIMO_LINKER_IS_LLD := $(if $(filter lld lld-% ld.lld ld.lld-%,$(notdir $(strip $(PRIMO_LINKER)))),yes,$(if \
    $(strip $(PRIMO_LINKER)),,$(if $(shell $(CC) -Wl,--version 2>/dev/null | head -1 | grep 'LLD'),yes)))
ifeq ($(PRIMO_LINKER_IS_LLD)$(shell uname -s),yesLinux)
PRIMO_LDFLAGS += -Wl,--symbol-ordering-file=$(HOT_SYMBOLS) -Wl,--no-warn-symbol-ordering
endif

CPPFLAGS += $(PRIMO_CPPFLAGS)
CFLAGS += $(PRIMO_CFLAGS)
CXXFLAGS += $(PRIMO_CXXFLAGS)
LDFLAGS += $(PRIMO_LDFLAGS)
LDLIBS += $(PRIMO_LDLIBS)

# Optional per-file override for CLHash experiments, e.g.
# make CLHASH_EXTRA_FLAGS="-DCLHASH_ASM_CASE18_MASK_PTRS=0"
# This reaches the two CLHash TUs ONLY, so it must never carry a knob that is a
# layout contract with verus.cpp -- those go in PRIMO_EXTRA_CPPFLAGS, which
# every TU sees. PRIMO_CLHASH_X2_JOURNAL_PAIRS half-applied would make the
# restore loop read the wrong journal layout. The x2 symbol names turn that
# into a link error, but the message here is the useful one. Refuse it up front.
CLHASH_EXTRA_FLAGS ?=
CLHASH_LAYOUT_KNOBS = PRIMO_CLHASH_X2_JOURNAL_PAIRS
$(foreach knob,$(CLHASH_LAYOUT_KNOBS),\
  $(if $(findstring $(knob),$(CLHASH_EXTRA_FLAGS)),\
    $(error $(knob) is a cross-TU layout contract between the CLHash entries and verus.cpp; CLHASH_EXTRA_FLAGS reaches only the CLHash TUs. Use: make PRIMO_EXTRA_CPPFLAGS=-D$(knob)=<value>)))

SOURCES_C = \
	src/utils/dns_fallback.c \
	src/algorithm/clhash_native.c \
	src/algorithm/clhash_native_noasm.c \
	src/algorithm/clhash_native_exact.c \
	src/algorithm/clhash_native_v23.c \
	src/algorithm/clhash_native_v23_exact.c \
	src/algorithm/haraka_native.c \
	src/algorithm/verus_selftest.c \
	src/algorithm/cpu_features.c \
	src/algorithm/scrypt_neon.c \
	src/algorithm/sha256_neon.c

SOURCES_CPP = \
	src/main.cpp \
	src/config.cpp \
	src/api.cpp \
	src/miner.cpp \
	src/dev_fee.cpp \
	src/stratum.cpp \
	src/stratum_state.cpp \
	src/stratum_job.cpp \
	src/stratum_rpc.cpp \
	src/stratum_handshake.cpp \
	src/stratum_transport.cpp \
	src/stratum_session.cpp \
	src/stratum_standard.cpp \
	src/stratum_verus.cpp \
	src/algorithm/verus.cpp \
	src/utils/log.cpp

ifneq ($(PRIMO_RANDOMX),0)
SOURCES_CPP += src/algorithm/randomx_algo.cpp \
	src/stratum_xmr.cpp
endif

SOURCES_ASM = \
	src/algorithm/sha256_ce_asm.S \
	src/algorithm/sha256_ce_asm_nopre.S \
	src/algorithm/sha256_ce_asm_ref.S \
	src/algorithm/scrypt_blockmix_asm.S

OBJECTS = $(SOURCES_C:.c=.o) $(SOURCES_CPP:.cpp=.o) $(SOURCES_ASM:.S=.o)


# Stack protection on the CONTROL PLANE only: the code that parses pool
# messages, configs and API requests. The hashing TUs keep
# -fno-stack-protector from COMMON_OPT_FLAGS. miner.cpp is deliberately NOT
# here: LTO inlines the sha256d/scrypt/RandomX scan drivers into its
# scanhash_dispatch, so protecting it would reach the hashing code. A later
# flag wins, so this overrides the global -fno-stack-protector for these
# objects only. Check after a change: no hashing function may call
# __stack_chk_fail (objdump), with RandomX on and off.
CONTROL_PLANE_SOURCES = src/main.cpp src/config.cpp src/api.cpp src/dev_fee.cpp \
	src/stratum.cpp src/stratum_state.cpp src/stratum_job.cpp src/stratum_rpc.cpp \
	src/stratum_handshake.cpp src/stratum_transport.cpp src/stratum_session.cpp \
	src/stratum_standard.cpp src/stratum_verus.cpp src/stratum_xmr.cpp \
	src/utils/log.cpp src/utils/dns_fallback.c
CONTROL_PLANE_OBJECTS = $(addsuffix .o,$(basename $(CONTROL_PLANE_SOURCES))) \
	$(addsuffix .testhooks.o,$(basename $(filter %.cpp,$(CONTROL_PLANE_SOURCES))))
# (miner.testhooks.o stays unprotected like miner.o.)
$(CONTROL_PLANE_OBJECTS): CFLAGS += -fstack-protector-strong
$(CONTROL_PLANE_OBJECTS): CXXFLAGS += -fstack-protector-strong

TARGET = primo-arm-miner


.PHONY: all clean test print-objects print-toolchain

all: $(TARGET)

# Tests. The full test suite is kept outside the public repository; when it is
# in place (tests/suite.mk) `make test` runs it. Without it, `make test` runs the
# basic share round-trip checks in tests/run_tests.sh.
-include tests/suite.mk
ifndef PRIMO_SUITE
test: $(TARGET)
	@bash tests/run_tests.sh ./$(TARGET)
endif


# Objects depend on the flag set they were built with: switching CC,
# PRIMO_RANDOMX, PRIMO_EXTRA_* or a profile without `make clean` used to link
# stale objects. The stamp's content is the flag set; it is rewritten (and so
# newer than every object) only when that set changes. (Edits to this
# Makefile itself are not tracked; `make clean` after those.)
BUILD_FLAGS_STAMP = .build-flags
BUILD_FLAGS_NOW := $(strip $(CC) | $(CXX) | $(CPPFLAGS) | $(CFLAGS) | $(CXXFLAGS) | $(LDFLAGS) | $(LDLIBS) | $(CLHASH_EXTRA_FLAGS))
ifneq ($(BUILD_FLAGS_NOW),$(strip $(file <$(BUILD_FLAGS_STAMP))))
$(file >$(BUILD_FLAGS_STAMP),$(BUILD_FLAGS_NOW))
endif
$(OBJECTS) $(TEST_HOOK_OBJECTS): $(BUILD_FLAGS_STAMP)

# The vendored RandomX build: rebuilt (incrementally, by its own cmake) when
# its sources or the compiler change, not only when the archive is missing.
RANDOMX_FLAGS_STAMP = $(RANDOMX_DIR)/.primo-build-compiler
# A compiler that is a small wrapper script (build_termux.sh's .clang16-wrappers)
# keeps its path when it is re-minted for another toolchain: its content counts.
primo_wrapper_sum = $(shell f=$$(command -v $(1) 2>/dev/null); [ -n "$$f" ] && [ -f "$$f" ] && \
    [ $$(wc -c < "$$f") -lt 65536 ] && cksum < "$$f")
RANDOMX_COMPILER_NOW := $(strip $(CC) | $(CXX) | $(call primo_wrapper_sum,$(CC)) | $(call primo_wrapper_sum,$(CXX)))
ifneq ($(PRIMO_RANDOMX),0)
ifneq ($(RANDOMX_COMPILER_NOW),$(strip $(file <$(RANDOMX_FLAGS_STAMP))))
$(file >$(RANDOMX_FLAGS_STAMP),$(RANDOMX_COMPILER_NOW))
endif
endif
RANDOMX_SOURCES = $(wildcard $(RANDOMX_DIR)/src/*.cpp $(RANDOMX_DIR)/src/*.hpp \
                             $(RANDOMX_DIR)/src/*.c $(RANDOMX_DIR)/src/*.h $(RANDOMX_DIR)/src/*.S \
                             $(RANDOMX_DIR)/src/*/*.c $(RANDOMX_DIR)/src/*/*.h $(RANDOMX_DIR)/src/*/*.S \
                             $(RANDOMX_DIR)/src/*/*.inc $(RANDOMX_DIR)/CMakeLists.txt)

$(TARGET): $(OBJECTS) $(RANDOMX_LINK) $(HOT_SYMBOLS) $(BUILD_FLAGS_STAMP)
	@echo "Linking $(TARGET)..."
	$(CXX) $(OBJECTS) $(RANDOMX_LINK) $(LDFLAGS) $(LDLIBS) -o $(TARGET)
	@echo "Build complete!"
	@ls -lh $(TARGET)

# cmake build of the vendored library (see PRIMO_RANDOMX notes above).
# Not removed by `clean` — `make randomx-clean` rebuilds it from scratch. A
# compiler change starts a fresh build dir (cmake caches the compiler).
$(RANDOMX_LIB): $(RANDOMX_SOURCES) $(RANDOMX_FLAGS_STAMP)
	@echo "Building vendored RandomX library..."
	@if [ -f $(RANDOMX_BUILD_DIR)/CMakeCache.txt ] && \
	    { ! grep -qx 'CMAKE_CXX_COMPILER:[A-Z]*=$(shell command -v $(CXX) 2>/dev/null || echo $(CXX))' $(RANDOMX_BUILD_DIR)/CMakeCache.txt || \
	      ! cmp -s $(RANDOMX_FLAGS_STAMP) $(RANDOMX_BUILD_DIR)/.primo-build-compiler; }; then \
		echo "  compiler changed: fresh RandomX build dir"; rm -rf $(RANDOMX_BUILD_DIR); fi
	@# Isolated from the miner's flags: an environment CFLAGS/CXXFLAGS/LDFLAGS
	@# would reach cmake with -ffast-math -flto appended (make exports them),
	@# and the explicit empty flags reset a cache an earlier run contaminated.
	env -u CFLAGS -u CXXFLAGS -u LDFLAGS -u CPPFLAGS cmake -S $(RANDOMX_DIR) -B $(RANDOMX_BUILD_DIR) \
		-DCMAKE_BUILD_TYPE=Release -DCMAKE_C_FLAGS= -DCMAKE_CXX_FLAGS= \
		-DCMAKE_C_COMPILER=$(CC) -DCMAKE_CXX_COMPILER=$(CXX) >/dev/null
	env -u CFLAGS -u CXXFLAGS -u LDFLAGS -u CPPFLAGS cmake --build $(RANDOMX_BUILD_DIR) --target randomx \
		-j $(shell nproc 2>/dev/null || echo 4)
	@cp $(RANDOMX_FLAGS_STAMP) $(RANDOMX_BUILD_DIR)/.primo-build-compiler
	@touch $@

.PHONY: randomx-clean
randomx-clean:
	rm -rf $(RANDOMX_BUILD_DIR)

# Scrypt needs -fno-slp-vectorize: the in-place XOR loops get SLP-vectorized
# to NEON, causing NEON→scalar store forwarding penalty when scalar Salsa reads B
src/algorithm/scrypt_neon.o: src/algorithm/scrypt_neon.c
	@echo "Compiling $< (no SLP vectorize)..."
	$(CC) $(CPPFLAGS) $(DEPFLAGS) $(CFLAGS) $(SCRYPT_NOSLP_FLAG) -c $< -o $@

# Verus hot-path C files: match ccminer's exact compile environment.
# -fno-unroll-loops: ccminer CFLAGS omits -funroll-loops for C files; these
#   hand-tuned NEON/PMULL/AES intrinsics benefit from no extra unrolling.
# Global CPPFLAGS already provide:
#   -flax-vector-conversions
# NOTE: -fno-strict-aliasing is intentionally NOT set — its removal gives
#   +1.1-1.2% on Verus (CLHash mixed pointer types benefit from strict
#   aliasing letting the compiler reorder loads/stores), measured on the RK3588.
src/algorithm/clhash_native.o: src/algorithm/clhash_native.c
	@echo "Compiling $< (no unroll-loops, asm variant)..."
	$(CC) $(CPPFLAGS) $(DEPFLAGS) $(CFLAGS) -fno-unroll-loops $(CLHASH_EXTRA_FLAGS) -c $< -o $@

# No-asm variant of the same hot loop (wrapper #includes clhash_native.c with
# CLHASH_SYM_SUFFIX=_noasm + CLHASH_ASM_*=0). Same -fno-unroll-loops as above.
src/algorithm/clhash_native_noasm.o: src/algorithm/clhash_native_noasm.c src/algorithm/clhash_native.c
	@echo "Compiling $< (no unroll-loops, no-asm variant)..."
	$(CC) $(CPPFLAGS) $(DEPFLAGS) $(CFLAGS) -fno-unroll-loops $(CLHASH_EXTRA_FLAGS) -c $< -o $@

# The exact-mulhrs single-nonce entry (wrapper #includes clhash_native.c with
# CLHASH_SYM_SUFFIX=_exact, CLHASH_X1_ONLY and PRIMO_CLHASH_EXACT_MULHRS): the
# reference a share is re-checked against before it is submitted. Cold code.
src/algorithm/clhash_native_exact.o: src/algorithm/clhash_native_exact.c src/algorithm/clhash_native.c
	@echo "Compiling $< (no unroll-loops, exact-mulhrs x1 entry)..."
	$(CC) $(CPPFLAGS) $(DEPFLAGS) $(CFLAGS) -fno-unroll-loops $(CLHASH_EXTRA_FLAGS) -c $< -o $@

# VerusHash 2.3 (solution version 9): the x1/x2/x2f scan entries and the
# exact x1 re-check entry, both #including clhash_native.c with PRIMO_CLHASH_V23.
src/algorithm/clhash_native_v23.o: src/algorithm/clhash_native_v23.c src/algorithm/clhash_native.c
	@echo "Compiling $< (no unroll-loops, VerusHash 2.3 variant)..."
	$(CC) $(CPPFLAGS) $(DEPFLAGS) $(CFLAGS) -fno-unroll-loops $(CLHASH_EXTRA_FLAGS) -c $< -o $@

src/algorithm/clhash_native_v23_exact.o: src/algorithm/clhash_native_v23_exact.c src/algorithm/clhash_native.c
	@echo "Compiling $< (no unroll-loops, VerusHash 2.3 exact x1 entry)..."
	$(CC) $(CPPFLAGS) $(DEPFLAGS) $(CFLAGS) -fno-unroll-loops $(CLHASH_EXTRA_FLAGS) -c $< -o $@

src/algorithm/haraka_native.o: src/algorithm/haraka_native.c
	@echo "Compiling $< (no unroll-loops)..."
	$(CC) $(CPPFLAGS) $(DEPFLAGS) $(CFLAGS) -fno-unroll-loops -c $< -o $@

%.o: %.c
	@echo "Compiling $<..."
	$(CC) $(CPPFLAGS) $(DEPFLAGS) $(CFLAGS) -c $< -o $@

%.o: %.cpp
	@echo "Compiling $<..."
	$(CXX) $(CPPFLAGS) $(DEPFLAGS) $(CXXFLAGS) -c $< -o $@

%.o: %.S
	@echo "Assembling $<..."
	$(CC) $(CPPFLAGS) $(DEPFLAGS) $(CFLAGS) -c $< -o $@

clean:
	rm -f $(OBJECTS) $(OBJECTS:.o=.d) $(TARGET) $(SUITE_CLEAN)
	@echo "Clean complete"

# The object list for this configuration (PRIMO_RANDOMX etc.), for scripts
# that relink outside make (android/build_native_termux.sh) instead of
# globbing src/**/*.o, which picks up stale objects of another build.
print-objects:
	@echo $(OBJECTS)

# CC|CXX|PRIMO_LINKER as this make resolves them (the fixture runners' default).
print-toolchain:
	@echo '$(CC)|$(CXX)|$(PRIMO_LINKER)'

-include $(OBJECTS:.o=.d) $(TEST_HOOK_OBJECTS:.o=.d)
