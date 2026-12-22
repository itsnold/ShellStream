#pragma once

#include <cstdint>
#include <vector>

#include "config.h"

namespace crypto {

// Parses the SSP1 payload header, decrypts the body and verifies its CRC32.
bool decrypt_payload(const std::vector<uint8_t>& blob,
                     EncryptionAlgo expected_algorithm,
                     const std::vector<uint8_t>& key,
                     std::vector<uint8_t>& plaintext);

}  // namespace crypto
