// Environment stand-ins shared by the harnesses (nothing here replaces felix86 code).
//  * je_jemalloc_{prefork,postfork_*}: felix86 calls them around fork(); the harnesses do not link
//    jemalloc (it would replace malloc under ASan), and never fork.
//  * harness_init(): turn the logger off so logging cost does not dominate.
#include <stdlib.h>
#include "felix86/common/global.hpp"
#include "support.hpp"

extern "C" {
void je_jemalloc_prefork() {}
void je_jemalloc_postfork_parent() {}
void je_jemalloc_postfork_child() {}
}

void harness_init() {
    static bool done = false;
    if (done) {
        return;
    }
    done = true;
    if (getenv("HARNESS_LOG")) { // debugging aid: keep felix86's log on stderr
        return;
    }
    g_output_fd = -1; // felix86's Logger drops the message when there is no output fd and no log file
}

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

std::string write_input_file(const uint8_t* data, size_t size) {
    const char* dir = getenv("TMPDIR");
    std::string path = std::string(dir && *dir ? dir : "/tmp") + "/felix86-fuzz-XXXXXX";
    int fd = mkstemp(path.data());
    if (fd < 0) {
        abort();
    }
    size_t off = 0;
    while (off < size) {
        ssize_t n = write(fd, data + off, size - off);
        if (n <= 0) {
            abort();
        }
        off += n;
    }
    close(fd);
    return path;
}
