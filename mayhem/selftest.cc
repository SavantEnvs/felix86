// Known-answer checks of felix86's untrusted-input parsers, built with the project's normal flags (no
// sanitizers) and run by mayhem/test.sh. Each check prints `PASS <name>` or `FAIL <name>`.
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <string>
#include <vector>
#include "felix86/common/config.hpp"
#include "felix86/common/elf.hpp"
#include "felix86/common/pe.hpp"
#include "felix86/common/script.hpp"
#include "support.hpp"

static int failures = 0;

static void check(const char* name, bool ok) {
    printf("%s %s\n", ok ? "PASS" : "FAIL", name);
    if (!ok) {
        failures++;
    }
}

static std::string file_with(const std::vector<uint8_t>& bytes) {
    return write_input_file(bytes.data(), bytes.size());
}

static std::string file_with(const std::string& text) {
    return write_input_file((const uint8_t*)text.data(), text.size());
}

static std::vector<uint8_t> elf_header(uint8_t cls, uint16_t machine) {
    std::vector<uint8_t> h(64, 0);
    h[0] = 0x7f, h[1] = 'E', h[2] = 'L', h[3] = 'F';
    h[4] = cls; // 1 = ELF32, 2 = ELF64
    h[5] = 1;   // little endian
    h[6] = 1;
    h[16] = 2; // ET_EXEC
    h[18] = machine & 0xff, h[19] = machine >> 8;
    return h;
}

static std::vector<uint8_t> pe_header(uint16_t machine) {
    std::vector<uint8_t> h(0x40 + 4 + 20 + 8, 0);
    h[0] = 'M', h[1] = 'Z';
    h[0x3c] = 0x40; // e_lfanew
    h[0x40] = 'P', h[0x41] = 'E';
    h[0x44] = machine & 0xff, h[0x45] = machine >> 8;
    return h;
}

int main() {
    harness_init();

    // Config: TOML values land in the right fields with the right source; garbage leaves the defaults.
    {
        std::string toml = file_with(std::string("[General]\nrootfs_path = \"/tmp/rootfs-x\"\n[Performance]\nmax_block_size = 123\nprotect_pages = false\n"));
        Config c = Config::load(toml, true);
        check("config rootfs_path", c.getConfigString("general", "rootfs_path") == std::optional<std::string>("/tmp/rootfs-x"));
        check("config max_block_size", c.getConfigString("performance", "max_block_size") == std::optional<std::string>("0x7b"));
        check("config protect_pages", !c.protect_pages);
        check("config source is file", c.getConfigSource("general", "rootfs_path") == std::optional<ConfigSource>(ConfigSource::File));
        check("config untouched default", c.max_block_size == 123 && c.rootfs_path == "/tmp/rootfs-x" && c.verbose == false);
        Config p{};
        check("profile loads", Config::loadProfile(p, toml));
        check("profile source", p.getConfigSource("performance", "max_block_size") == std::optional<ConfigSource>(ConfigSource::Profile));
        check("profile value", p.max_block_size == 123);
        unlink(toml.c_str());

        std::string bad = file_with(std::string("[General\nrootfs_path = = \n"));
        Config d = Config::load(bad, true);
        check("config garbage keeps defaults", d.rootfs_path.empty() && d.max_block_size == Config{}.max_block_size);
        Config q{};
        check("profile garbage rejected", !Config::loadProfile(q, bad));
        unlink(bad.c_str());
    }

    // Script: shebang interpreter and arguments.
    {
        std::string s = file_with(std::string("#!/bin/sh -e -x\necho hi\n"));
        check("script peek", Script::Peek(s) == Script::PeekResult::Script);
        Script script(s);
        check("script interpreter", script.GetInterpreter() == "/bin/sh");
        check("script args", script.GetArgs() == "-e -x");
        unlink(s.c_str());
        std::string n = file_with(std::string("echo not a script\n"));
        check("script peek rejects plain file", Script::Peek(n) == Script::PeekResult::NotScript);
        unlink(n.c_str());
    }

    // ELF: class / machine classification.
    {
        std::string e64 = file_with(elf_header(2, 62));
        std::string e32 = file_with(elf_header(1, 3));
        std::string arm = file_with(elf_header(2, 183));
        std::string junk = file_with(std::string("not an elf at all, just text"));
        check("elf64 x86-64", Elf::Peek(e64) == Elf::PeekResult::Elf64);
        check("elf32 i386", Elf::Peek(e32) == Elf::PeekResult::Elf32);
        check("elf aarch64 rejected", Elf::Peek(arm) == Elf::PeekResult::NotElf);
        check("elf junk rejected", Elf::Peek(junk) == Elf::PeekResult::NotElf);
        unlink(e64.c_str()), unlink(e32.c_str()), unlink(arm.c_str()), unlink(junk.c_str());
    }

    // PE: machine classification.
    {
        std::string p64 = file_with(pe_header(0x8664));
        std::string p32 = file_with(pe_header(0x14c));
        std::string parm = file_with(pe_header(0xaa64));
        std::string junk = file_with(std::string(200, 'A'));
        check("pe x64", PE::Peek(p64) == PE::PeekResult::PE_x64);
        check("pe i386", PE::Peek(p32) == PE::PeekResult::PE_i386);
        check("pe arm64 rejected", PE::Peek(parm) == PE::PeekResult::NotPE);
        check("pe junk rejected", PE::Peek(junk) == PE::PeekResult::NotPE);
        unlink(p64.c_str()), unlink(p32.c_str()), unlink(parm.c_str()), unlink(junk.c_str());
    }

    printf("selftest: %d failure(s)\n", failures);
    return failures ? 1 : 0;
}
