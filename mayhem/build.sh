#!/usr/bin/env bash
#
# mayhem/build.sh — builds felix86_core (sanitized, DWARF 3), the fuzz harnesses, and the test runner.
# Runs in /mayhem as `mayhem`; re-runnable and offline (everything it builds comes from the checkout).
set -euo pipefail

[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${SRC:=/mayhem}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"

# 1) The project: the whole felix86 core (loader, config, HLE and the x86->RISC-V recompiler) builds on an
#    x86-64 host; only the output cannot run there. Thunking (GL/Vulkan/X11) is off, as upstream allows.
#    jemalloc is built by upstream's CMake but not linked into the harnesses (see mayhem/support.cc).
#    -fsanitize=fuzzer-no-link: SanCov edge instrumentation on the project, so libFuzzer sees the fuzzed code.
#    The assert()s stay on: RelWithDebInfo would add -DNDEBUG, so the build type's own flags are replaced
#    (no -DNDEBUG) and -UNDEBUG is a backstop.
COV="-fsanitize=fuzzer-no-link"
cmake -G Ninja -B build -DFELIX86_BUILD_THUNKING=OFF -DCMAKE_BUILD_TYPE=RelWithDebInfo \
    -DCMAKE_C_FLAGS_RELWITHDEBINFO="-O2" -DCMAKE_CXX_FLAGS_RELWITHDEBINFO="-O2" \
    -DCMAKE_C_FLAGS="$SANITIZER_FLAGS $DEBUG_FLAGS $COV -UNDEBUG" \
    -DCMAKE_CXX_FLAGS="$SANITIZER_FLAGS $DEBUG_FLAGS $COV -UNDEBUG"
cmake --build build --target felix86_core -j"$MAYHEM_JOBS"

# Compile flags exactly as upstream's felix86_core uses them (taken from the configured build).
INCS="-DZYCORE_STATIC_BUILD -DZYDIS_STATIC_BUILD -DZYDIS_DISABLE_AVX512 -DZYDIS_DISABLE_ENCODER -DZYDIS_DISABLE_KNC
 -I$SRC/include -I$SRC/src -I$SRC/external/robin-map/include -I$SRC/external/json -I$SRC/external/biscuit/include
 -I$SRC/external/tomlc17 -I$SRC/external/FEX/include -I$SRC/external/zydis/include -I$SRC/build/external/zydis
 -I$SRC/external/zydis/dependencies/zycore/include -I$SRC/build/external/zydis/zycore -I$SRC/external/fmt/include
 -I$SRC/external/berkeley-softfloat-3/source/include -I$SRC/external/cephes/include -I$SRC/build/generated -I$SRC/mayhem"
CXXFLAGS="$COV -std=gnu++20 -fno-rtti -fno-exceptions -O1 -include $SRC/src/felix86/common/assert_override.hpp"
B=build
LIBS="-Wl,--start-group $B/libfelix86_core.a $B/external/zydis/libZydis.a $B/external/zydis/zycore/libZycore.a
 $B/external/fmt/libfmt.a $B/libtomlc17.a $B/external/biscuit/src/libbiscuit.a
 $B/external/berkeley-softfloat-3/libberkeley-softfloat.a $B/external/cephes/libcephes.a
 $B/libgit_version.a $B/src/felix86/hle/vdso/libx64_vdso.a -Wl,--end-group -ldl -lpthread"

OUT="$SRC/build/harness"
mkdir -p "$OUT"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$OUT/standalone_main.o"
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS $CXXFLAGS $INCS -c mayhem/lsan_off.cc -o "$OUT/lsan_off.o"
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS $CXXFLAGS $INCS -c mayhem/support.cc -o "$OUT/support.o"

# libFuzzer harnesses (+ a -standalone reproducer each)
for h in fuzz_config fuzz_pe fuzz_recompile; do
    $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $CXXFLAGS $INCS -c "mayhem/$h.cc" -o "$OUT/$h.o"
    $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$OUT/$h.o" "$OUT/support.o" "$OUT/lsan_off.o" $LIBS -o "$SRC/$h"
    $CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$OUT/$h.o" "$OUT/support.o" "$OUT/lsan_off.o" "$OUT/standalone_main.o" $LIBS -o "$SRC/$h-standalone"
done

# file-input harnesses (felix86 exit()s on malformed input, so these are plain mains)
for h in fuzz_script fuzz_elf; do
    $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $CXXFLAGS $INCS -c "mayhem/$h.cc" -o "$OUT/$h.o"
    $CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$OUT/$h.o" "$OUT/support.o" "$OUT/lsan_off.o" $LIBS -o "$SRC/$h"
done

# 3) The functional checks (mayhem/selftest.cc), built with the project's NORMAL flags: a separate felix86_core
#    build without sanitizers/coverage, under build/ (gitignored), so test.sh only runs the result.
#    Also builds upstream's vendored Catch2 and, from tests/Unit, the host-side unit tests (mmap, shmat, paths)
#    into one runner. tests/FEX and tests/Binaries need a RISC-V host to execute the emitted code: not built.
cmake -G Ninja -B build/normal -DFELIX86_BUILD_THUNKING=OFF -DBUILD_TESTS=ON -DCMAKE_BUILD_TYPE=RelWithDebInfo \
    -DCMAKE_C_FLAGS_RELWITHDEBINFO="-O2" -DCMAKE_CXX_FLAGS_RELWITHDEBINFO="-O2" \
    -DCMAKE_C_FLAGS="$COVERAGE_FLAGS -UNDEBUG" -DCMAKE_CXX_FLAGS="$COVERAGE_FLAGS -UNDEBUG" -S "$SRC"
cmake --build build/normal --target felix86_core Catch2WithMain -j"$MAYHEM_JOBS"
N=build/normal
NLIBS="-Wl,--start-group $N/libfelix86_core.a $N/external/zydis/libZydis.a $N/external/zydis/zycore/libZycore.a
 $N/external/fmt/libfmt.a $N/libtomlc17.a $N/external/biscuit/src/libbiscuit.a
 $N/external/berkeley-softfloat-3/libberkeley-softfloat.a $N/external/cephes/libcephes.a
 $N/libgit_version.a $N/src/felix86/hle/vdso/libx64_vdso.a -Wl,--end-group -ldl -lpthread"
NINCS="${INCS//$SRC\/build\//$SRC/build/normal/}"
NOUT="$SRC/build/normal/harness"
mkdir -p "$NOUT"
$CXX $COVERAGE_FLAGS -std=gnu++20 -fno-rtti -fno-exceptions -O1 -include "$SRC/src/felix86/common/assert_override.hpp" $NINCS \
    -c mayhem/support.cc -o "$NOUT/support.o"
$CXX $COVERAGE_FLAGS -std=gnu++20 -fno-rtti -fno-exceptions -O1 -include "$SRC/src/felix86/common/assert_override.hpp" $NINCS \
    -c mayhem/selftest.cc -o "$NOUT/selftest.o"
$CXX $COVERAGE_FLAGS "$NOUT/selftest.o" "$NOUT/support.o" $NLIBS -o "$SRC/build/normal/felix86-selftest"

# Upstream's Catch2 unit tests that run on any host (tests/common.cpp is their listener that sets up globals).
UCXX="$COVERAGE_FLAGS -UNDEBUG -std=gnu++20 -fno-rtti -fexceptions -fno-operator-names -O1 -DCATCH_CONFIG_PREFIX_ALL -DSOURCE_PATH_SIZE=$(( ${#SRC} + 1 ))
 -include $SRC/src/felix86/common/assert_override.hpp $NINCS -I$SRC/external/Catch2/src -I$SRC/build/normal/external/Catch2/generated-includes -I$SRC/tests"
UOBJS=""
for f in mayhem/unit_listener.cpp tests/Unit/mmap.cpp tests/Unit/shmat.cpp tests/Unit/paths.cpp; do
    o="$NOUT/unit_$(basename "$f" .cpp).o"
    $CXX $UCXX -c "$f" -o "$o"
    UOBJS="$UOBJS $o"
done
CATCH_LIBS="$(find "$SRC/build/normal/external/Catch2" -name 'libCatch2*.a' | sort | tr '\n' ' ')"
$CXX $COVERAGE_FLAGS $UOBJS "$NOUT/support.o" -Wl,--start-group $CATCH_LIBS $NLIBS -Wl,--end-group -o "$SRC/build/normal/felix86-unit-tests"
