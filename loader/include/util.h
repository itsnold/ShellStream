#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <windows.h>

namespace util {

inline constexpr size_t kMaxPayloadBytes = 64u * 1024u * 1024u;

std::wstring decode_wide(const wchar_t* encoded, size_t length, uint8_t key);
uint32_t crc32(const uint8_t* data, size_t length);
void secure_zero(void* data, size_t length);
void debug_log(const wchar_t* message);

}  // namespace util
