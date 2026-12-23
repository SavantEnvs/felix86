// File-input target: Script::Peek + Script(path) (shebang interpreter/argument parsing).
// felix86 reports malformed scripts with ERROR() -> exit(1), so this is a file-input target
// (a libFuzzer harness would report every one as "fuzz target exited").
#include <stdio.h>
#include "felix86/common/script.hpp"
#include "support.hpp"

int main(int argc, char** argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s <script file>\n", argv[0]);
        return 2;
    }
    harness_init();
    if (Script::Peek(argv[1]) != Script::PeekResult::Script) {
        return 0;
    }
    Script script(argv[1]);
    printf("interpreter=%s args=%s\n", script.GetInterpreter().c_str(), script.GetArgs().c_str());
    return 0;
}
