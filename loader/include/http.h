#pragma once

#include <cstdint>
#include <vector>

#include "config.h"

namespace http {

// Downloads the staged payload with WinHTTP, retrying according to the config.
bool fetch_payload(const LoaderConfig& config, std::vector<uint8_t>& output);

}  // namespace http
