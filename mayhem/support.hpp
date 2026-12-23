#pragma once
#include <stddef.h>
#include <stdint.h>
#include <string>

void harness_init();

// Writes the fuzz bytes into a fresh file under $TMPDIR (default /tmp) and returns its path.
// The caller removes it with unlink().
std::string write_input_file(const uint8_t* data, size_t size);
