// Config::load / Config::loadProfile: tomlc17 parser plus the table-to-config mapping.
#include <unistd.h>
#include "felix86/common/config.hpp"
#include "support.hpp"

extern "C" int LLVMFuzzerInitialize(int*, char***) {
    harness_init();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    std::string path = write_input_file(data, size);
    // ignore_envs: the result must depend only on the input, not the environment
    Config config = Config::load(path, true);
    Config profile{};
    Config::loadProfile(profile, path);
    // exercise the read side of what was loaded
    (void)config.getConfigString("general", "rootfs_path");
    (void)profile.getConfigSourceString("general", "rootfs_path");
    unlink(path.c_str());
    return 0;
}
