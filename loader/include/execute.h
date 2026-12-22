#pragma once

#include <cstdint>
#include <vector>

#include "config.h"

namespace execute {

// Maps the plaintext shellcode and runs it using the configured method.
bool run_payload(const LoaderConfig& config, const std::vector<uint8_t>& payload);

}  // namespace execute
