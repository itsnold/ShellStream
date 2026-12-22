#pragma once

#include <cstdint>
#include <string>
#include <vector>

enum class EncryptionAlgo : uint8_t {
  None = 0,
  Xor = 1,
  Aes256Cbc = 2,
};

enum class ExecutionMethod : uint8_t {
  Self = 0,
  Thread = 1,
  Spawn = 2,
};

struct LoaderConfig {
  std::wstring host;
  uint16_t port = 80;
  std::wstring path;
  bool https = false;
  std::wstring user_agent;
  std::wstring header_name;
  std::wstring header_value;
  EncryptionAlgo encryption = EncryptionAlgo::Xor;
  std::vector<uint8_t> key;
  uint32_t retry_delay_ms = 5000;
  uint32_t max_attempts = 0;  // 0 = retry forever
  ExecutionMethod execution = ExecutionMethod::Thread;
  std::wstring target_process;
};

LoaderConfig load_config();
