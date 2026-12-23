// x86 bytes -> Recompiler::compile (Zydis decode, IR/handler emission, optimizer, RISC-V emission).
// The fuzz bytes are the guest code of one block. felix86 guest addresses are host addresses, so the code
// is placed in an executable page and compiled; the emitted RISC-V code is never run (this is an x86-64 host).
// 64-bit guest mode only: 32-bit guests branch within the low 4 GiB, which the sanitizers' address space does not leave free.
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include "felix86/common/config.hpp"
#include "felix86/common/global.hpp"
#include "felix86/common/perf.hpp"
#include "felix86/common/state.hpp"
#include "felix86/hle/mmap.hpp"
#include "felix86/v2/handlers.hpp"
#include "felix86/v2/recompiler.hpp"
#include "support.hpp"

static constexpr size_t kPage = 4096;
static constexpr size_t kMaxCode = 2 * kPage;
static u8* g_code;
static ThreadState* g_state;
static bool g_in_target;

// felix86 reports internal errors (ERROR/ASSERT/UNIMPLEMENTED) with exit(1). Turn that into an abort while
// the fuzzed call is running, so it is reported as a crash instead of "fuzz target exited".
static void abort_if_exit_inside_target() {
    if (g_in_target) {
        abort();
    }
}

extern "C" int LLVMFuzzerInitialize(int*, char***) {
    harness_init();
    // The host is x86-64 so nothing is probed: describe a RISC-V board with the extensions felix86 expects
    // (RVV with VLEN=256 so the AVX paths are emitted, plus Zba/Zbb/Zbs).
    Extensions::G = Extensions::C = Extensions::V = true;
    Extensions::Zba = Extensions::Zbb = Extensions::Zbs = true;
    Extensions::VLEN = 256;
    Handlers::initialize(); // registers the per-mnemonic handlers (otherwise every instruction is "unhandled")
    atexit(abort_if_exit_inside_target);
    g_config.protect_pages = false;     // as upstream's own tests do: no mprotect of the guest code
    g_config.self_validating_blocks = false;
    g_mapper = std::make_unique<Mapper>();
    g_process_globals.perf = std::make_unique<Perf>();
    // felix86 guest addresses are host addresses, and block compilation follows relative branches (scan-ahead) up to
    // 2 GiB either way, decoding whatever is there. The emulator turns a fault there into a guest signal through its
    // signal handlers, which this harness does not install; so give the code a zero-filled, read+exec window
    // (zeros decode as `add [rax], al`) wide enough for two chained rel32 branches, and write the input into its middle.
    constexpr size_t window = 12ull << 30;
    u8* base = (u8*)mmap(nullptr, window, PROT_READ | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (base == MAP_FAILED) {
        abort();
    }
    g_code = base + window / 2;
    if (mprotect(g_code, kMaxCode, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        abort();
    }
    g_state = ThreadState::Create();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 1) {
        return -1;
    }
    if (size > kMaxCode) {
        size = kMaxCode;
    }
    memset(g_code, 0x90, kMaxCode); // the rest of the block is NOPs: the block ends at the end of the mapping
    memcpy(g_code, data, size);
    g_state->ctx.cs = 0x33;
    g_in_target = true;
    g_state->recompiler->compile(g_state, (u64)g_code);
    g_in_target = false;
    g_state->recompiler->clearCodeCache(g_state); // each input compiles into an empty cache
    return 0;
}
