#include "crypto.h"

#include <windows.h>
#include <bcrypt.h>

#include <cstring>

#include "util.h"

namespace {

constexpr uint8_t kMagic[4] = {'S', 'S', 'P', '1'};
constexpr size_t kHeaderSize = 32;
constexpr size_t kIvSize = 16;

uint32_t read_le32(const uint8_t* data) {
  return static_cast<uint32_t>(data[0]) |
         (static_cast<uint32_t>(data[1]) << 8) |
         (static_cast<uint32_t>(data[2]) << 16) |
         (static_cast<uint32_t>(data[3]) << 24);
}

bool bcrypt_ok(NTSTATUS status) { return status >= 0; }

struct AlgorithmHandle {
  BCRYPT_ALG_HANDLE value = nullptr;
  ~AlgorithmHandle() {
    if (value) {
      BCryptCloseAlgorithmProvider(value, 0);
    }
  }
};

struct KeyHandle {
  BCRYPT_KEY_HANDLE value = nullptr;
  ~KeyHandle() {
    if (value) {
      BCryptDestroyKey(value);
    }
  }
};

bool aes256_cbc_decrypt(const uint8_t* ciphertext,
                        size_t cipher_length,
                        const uint8_t* iv,
                        const std::vector<uint8_t>& key,
                        std::vector<uint8_t>& output) {
  if (key.size() != 32 || cipher_length == 0 || (cipher_length % 16) != 0) {
    return false;
  }

  AlgorithmHandle algorithm;
  KeyHandle key_handle;

  if (!bcrypt_ok(BCryptOpenAlgorithmProvider(&algorithm.value, BCRYPT_AES_ALGORITHM,
                                             nullptr, 0))) {
    return false;
  }

  if (!bcrypt_ok(BCryptSetProperty(
          algorithm.value, BCRYPT_CHAINING_MODE,
          reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(BCRYPT_CHAIN_MODE_CBC)),
          sizeof(BCRYPT_CHAIN_MODE_CBC), 0))) {
    return false;
  }

  if (!bcrypt_ok(BCryptGenerateSymmetricKey(
          algorithm.value, &key_handle.value, nullptr, 0,
          const_cast<PUCHAR>(key.data()), static_cast<ULONG>(key.size()), 0))) {
    return false;
  }

  output.resize(cipher_length);
  uint8_t iv_copy[kIvSize];
  std::memcpy(iv_copy, iv, kIvSize);

  ULONG produced = 0;
  const NTSTATUS status = BCryptDecrypt(
      key_handle.value, const_cast<PUCHAR>(ciphertext),
      static_cast<ULONG>(cipher_length), nullptr, iv_copy,
      static_cast<ULONG>(sizeof(iv_copy)), output.data(),
      static_cast<ULONG>(output.size()), &produced, 0);

  if (!bcrypt_ok(status)) {
    output.clear();
    return false;
  }

  output.resize(produced);
  return true;
}

}  // namespace

namespace crypto {

bool decrypt_payload(const std::vector<uint8_t>& blob,
                     EncryptionAlgo expected_algorithm,
                     const std::vector<uint8_t>& key,
                     std::vector<uint8_t>& plaintext) {
  plaintext.clear();

  if (blob.size() < kHeaderSize) {
    util::debug_log(L"[shellstream] payload shorter than header\n");
    return false;
  }
  if (std::memcmp(blob.data(), kMagic, sizeof(kMagic)) != 0) {
    util::debug_log(L"[shellstream] bad payload magic\n");
    return false;
  }

  const uint8_t header_algorithm = blob[4];
  if (header_algorithm != static_cast<uint8_t>(expected_algorithm)) {
    util::debug_log(L"[shellstream] payload algorithm mismatch\n");
    return false;
  }

  const uint32_t plain_size = read_le32(blob.data() + 8);
  const uint32_t expected_crc = read_le32(blob.data() + 12);
  if (plain_size == 0 || plain_size > util::kMaxPayloadBytes) {
    util::debug_log(L"[shellstream] invalid plaintext size\n");
    return false;
  }

  const uint8_t* iv = blob.data() + 16;
  const uint8_t* body = blob.data() + kHeaderSize;
  const size_t body_length = blob.size() - kHeaderSize;
  std::vector<uint8_t> result;

  switch (expected_algorithm) {
    case EncryptionAlgo::None:
      if (body_length != plain_size) {
        return false;
      }
      result.assign(body, body + body_length);
      break;

    case EncryptionAlgo::Xor:
      if (key.empty() || body_length != plain_size) {
        util::debug_log(L"[shellstream] invalid XOR configuration\n");
        return false;
      }
      result.resize(plain_size);
      for (size_t i = 0; i < plain_size; ++i) {
        result[i] = static_cast<uint8_t>(body[i] ^ key[i % key.size()]);
      }
      break;

    case EncryptionAlgo::Aes256Cbc: {
      const size_t expected_cipher =
          (static_cast<size_t>(plain_size) + 15u) & ~static_cast<size_t>(15u);
      if (body_length != expected_cipher) {
        util::debug_log(L"[shellstream] invalid AES ciphertext length\n");
        return false;
      }
      if (!aes256_cbc_decrypt(body, body_length, iv, key, result)) {
        util::debug_log(L"[shellstream] AES decrypt failed\n");
        return false;
      }
      if (result.size() < plain_size) {
        return false;
      }
      result.resize(plain_size);
      break;
    }

    default:
      util::debug_log(L"[shellstream] unsupported payload algorithm\n");
      return false;
  }

  if (util::crc32(result.data(), result.size()) != expected_crc) {
    util::debug_log(L"[shellstream] payload CRC32 mismatch\n");
    util::secure_zero(result.data(), result.size());
    return false;
  }

  plaintext.swap(result);
  return true;
}

}  // namespace crypto
