// PE::Peek / PE::RegisterVolatileMemory: PE/COFF header and load-config parsing (Wine volatile metadata).
#include <unistd.h>
#include "felix86/common/pe.hpp"
#include "felix86/common/volatile.hpp"
#include "support.hpp"

extern "C" int LLVMFuzzerInitialize(int*, char***) {
    harness_init();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    std::string path = write_input_file(data, size);
    PE::PeekResult peek = PE::Peek(path);
    if (peek != PE::PeekResult::NotPE) {
        // RegisterVolatileMemory clears g_volatile first, so no state carries between inputs
        PE::RegisterVolatileMemory(path);
    }
    unlink(path.c_str());
    return 0;
}
