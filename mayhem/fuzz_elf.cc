// File-input target: the ELF loader. Elf::Peek, Elf::AddSymbols (static + dynamic symbol tables), and
// Elf::Load (program headers, interpreter path, segment mapping through the guest mapper).
// felix86 reports malformed ELFs with ERROR() -> exit(1), hence a file-input target.
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include "felix86/common/elf.hpp"
#include "felix86/common/perf.hpp"
#include "felix86/hle/mmap.hpp"
#include "support.hpp"

int main(int argc, char** argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s <elf file>\n", argv[0]);
        return 2;
    }
    harness_init();
    g_process_globals.perf = std::make_unique<Perf>(); // Elf::Load registers the executable range here
    g_mapper = std::make_unique<Mapper>();
    const char* path = argv[1];
    Elf::PeekResult peek = Elf::Peek(path);
    if (peek == Elf::PeekResult::NotElf) {
        return 0;
    }

    int fd = open(path, O_RDONLY);
    struct stat st;
    if (fd >= 0 && fstat(fd, &st) == 0 && st.st_size > 0) {
        void* map = mmap(nullptr, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
        if (map != MAP_FAILED) {
            std::map<u64, Symbol> symbols;
            Elf::AddSymbols(symbols, path, (u8*)map, (u8*)map + st.st_size);
            munmap(map, st.st_size);
        }
    }
    if (fd >= 0) {
        close(fd);
    }

    Elf elf(false);
    elf.Load(path);
    printf("entry=%lx okay=%d\n", (unsigned long)elf.GetEntrypoint(), (int)elf.Okay());
    return 0;
}
