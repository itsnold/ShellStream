#include "util.h"

#include <array>

namespace util {

std::wstring decode_wide(const wchar_t* encoded, size_t length, uint8_t key) {
  if (!encoded || length == 0) {
    return {};
  }

  std::wstring decoded(length, L'\0');
  for (size_t i = 0; i < length; ++i) {
    const uint16_t value = static_cast<uint16_t>(encoded[i]);
    decoded[i] = static_cast<wchar_t>(value ^ static_cast<uint16_t>(key));
  }
  return decoded;
}

uint32_t crc32(const uint8_t* data, size_t length) {
  static const auto table = [] {
    std::array<uint32_t, 256> entries{};
    for (uint32_t i = 0; i < 256; ++i) {
      uint32_t value = i;
      for (int bit = 0; bit < 8; ++bit) {
        value = (value & 1u) ? (0xEDB88320u ^ (value >> 1)) : (value >> 1);
      }
      entries[i] = value;
    }
    return entries;
  }();

  uint32_t crc = 0xFFFFFFFFu;
  for (size_t i = 0; i < length; ++i) {
    crc = table[(crc ^ data[i]) & 0xFFu] ^ (crc >> 8);
  }
  return ~crc;
}

void secure_zero(void* data, size_t length) {
  if (data && length > 0) {
    SecureZeroMemory(data, length);
  }
}

void debug_log(const wchar_t* message) {
#ifdef SS_DEBUG
  if (message) {
    OutputDebugStringW(message);
  }
#else
  (void)message;
#endif
}

}  // namespace util
