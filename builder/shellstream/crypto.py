"""Payload encryption helpers for ShellStream.

Implements the SSP1 payload container consumed by the C++ loader:

    offset  size  field
    0       4     magic "SSP1"
    4       1     algorithm id (0=none, 1=xor, 2=aes-256-cbc)
    5       3     reserved
    8       4     plaintext size (little-endian uint32)
    12      4     plaintext CRC32 (little-endian uint32)
    16      16    IV (zeroes for none/xor)
    32      ...   ciphertext (AES body is zero-padded to a 16-byte multiple)

AES-256-CBC is implemented in pure Python so the builder has no mandatory
third-party dependencies. When the ``cryptography`` package is available it is
used automatically for much faster encryption of large payloads.
"""

from __future__ import annotations

import secrets
import struct
import zlib
from typing import Optional

MAGIC = b"SSP1"
HEADER_SIZE = 32
IV_SIZE = 16
AES_KEY_SIZE = 32

ALG_NONE = 0
ALG_XOR = 1
ALG_AES = 2

ALGORITHM_IDS = {"none": ALG_NONE, "xor": ALG_XOR, "aes": ALG_AES}
ALGORITHM_NAMES = {value: key for key, value in ALGORITHM_IDS.items()}

_RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def _rotl8(value: int, shift: int) -> int:
    return ((value << shift) | (value >> (8 - shift))) & 0xFF


def _gf_mul(a: int, b: int) -> int:
    result = 0
    for _ in range(8):
        if b & 1:
            result ^= a
        carry = a & 0x80
        a = (a << 1) & 0xFF
        if carry:
            a ^= 0x1B
        b >>= 1
    return result


def _gf_pow(base: int, exponent: int) -> int:
    result = 1
    while exponent:
        if exponent & 1:
            result = _gf_mul(result, base)
        base = _gf_mul(base, base)
        exponent >>= 1
    return result


def _make_sbox() -> tuple[int, ...]:
    sbox = []
    for value in range(256):
        inverse = 0 if value == 0 else _gf_pow(value, 254)
        result = inverse
        for shift in range(1, 5):
            result ^= _rotl8(inverse, shift)
        sbox.append(result ^ 0x63)
    return tuple(sbox)


SBOX = _make_sbox()
_MUL2 = tuple(_gf_mul(value, 2) for value in range(256))
_MUL3 = tuple(_gf_mul(value, 3) for value in range(256))


def _sub_word(word: int) -> int:
    return (
        (SBOX[(word >> 24) & 0xFF] << 24)
        | (SBOX[(word >> 16) & 0xFF] << 16)
        | (SBOX[(word >> 8) & 0xFF] << 8)
        | SBOX[word & 0xFF]
    )


def _rot_word(word: int) -> int:
    return ((word << 8) | (word >> 24)) & 0xFFFFFFFF


def _expand_key_256(key: bytes) -> list[int]:
    if len(key) != AES_KEY_SIZE:
        raise ValueError("AES-256 requires a 32-byte key")

    words = [int.from_bytes(key[i : i + 4], "big") for i in range(0, 32, 4)]
    for index in range(8, 60):
        temp = words[index - 1]
        if index % 8 == 0:
            temp = _sub_word(_rot_word(temp)) ^ (_RCON[index // 8 - 1] << 24)
        elif index % 8 == 4:
            temp = _sub_word(temp)
        words.append(words[index - 8] ^ temp)

    round_keys: list[int] = []
    for word in words:
        round_keys.extend(word.to_bytes(4, "big"))
    return round_keys


def _encrypt_block(block: bytes, round_keys: list[int]) -> bytes:
    state = [block[i] ^ round_keys[i] for i in range(16)]

    for round_index in range(1, 14):
        state = [SBOX[value] for value in state]

        shifted = [0] * 16
        for row in range(4):
            for column in range(4):
                shifted[4 * column + row] = state[4 * ((column + row) % 4) + row]
        state = shifted

        mixed = [0] * 16
        for column in range(4):
            index = 4 * column
            a0, a1, a2, a3 = state[index : index + 4]
            mixed[index] = _MUL2[a0] ^ _MUL3[a1] ^ a2 ^ a3
            mixed[index + 1] = a0 ^ _MUL2[a1] ^ _MUL3[a2] ^ a3
            mixed[index + 2] = a0 ^ a1 ^ _MUL2[a2] ^ _MUL3[a3]
            mixed[index + 3] = _MUL3[a0] ^ a1 ^ a2 ^ _MUL2[a3]
        state = mixed

        key_offset = round_index * 16
        for i in range(16):
            state[i] ^= round_keys[key_offset + i]

    state = [SBOX[value] for value in state]
    shifted = [0] * 16
    for row in range(4):
        for column in range(4):
            shifted[4 * column + row] = state[4 * ((column + row) % 4) + row]
    state = shifted

    for i in range(16):
        state[i] ^= round_keys[14 * 16 + i]

    return bytes(state)


def _pad_blocks(data: bytes) -> bytes:
    padded_length = (len(data) + 15) // 16 * 16
    if padded_length == 0:
        padded_length = 16
    return data + b"\x00" * (padded_length - len(data))


def aes256_cbc_encrypt_pure(plaintext: bytes, key: bytes, iv: bytes) -> bytes:
    """Pure Python AES-256-CBC encryption with zero block padding."""
    if len(key) != AES_KEY_SIZE:
        raise ValueError("AES-256 requires a 32-byte key")
    if len(iv) != IV_SIZE:
        raise ValueError("AES-CBC requires a 16-byte IV")

    padded = _pad_blocks(plaintext)
    round_keys = _expand_key_256(key)
    previous = iv
    output = bytearray()

    for offset in range(0, len(padded), 16):
        block = bytes(
            a ^ b for a, b in zip(padded[offset : offset + 16], previous)
        )
        encrypted = _encrypt_block(block, round_keys)
        output.extend(encrypted)
        previous = encrypted

    return bytes(output)


def aes256_cbc_encrypt(plaintext: bytes, key: bytes, iv: bytes) -> bytes:
    """AES-256-CBC encryption with zero block padding.

    Uses the optional ``cryptography`` package when available and falls back
    to the pure Python implementation otherwise.
    """
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    except ImportError:
        return aes256_cbc_encrypt_pure(plaintext, key, iv)

    padded = _pad_blocks(plaintext)
    encryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return encryptor.update(padded) + encryptor.finalize()


def generate_key(algorithm: str) -> bytes:
    if algorithm == "aes":
        return secrets.token_bytes(AES_KEY_SIZE)
    if algorithm == "xor":
        return secrets.token_bytes(16)
    if algorithm == "none":
        return b""
    raise ValueError(f"unknown encryption algorithm: {algorithm!r}")


def pack_payload(
    plaintext: bytes,
    algorithm: str,
    key: bytes,
    iv: Optional[bytes] = None,
) -> bytes:
    """Build an SSP1 payload container around the supplied shellcode."""
    if algorithm not in ALGORITHM_IDS:
        raise ValueError(f"unknown encryption algorithm: {algorithm!r}")
    if not plaintext:
        raise ValueError("shellcode must not be empty")
    if len(plaintext) > 64 * 1024 * 1024:
        raise ValueError("shellcode exceeds the 64 MiB loader limit")

    algorithm_id = ALGORITHM_IDS[algorithm]
    crc = zlib.crc32(plaintext) & 0xFFFFFFFF

    if algorithm == "none":
        body = bytes(plaintext)
        iv_bytes = b"\x00" * IV_SIZE
    elif algorithm == "xor":
        if not key:
            raise ValueError("XOR encryption requires a non-empty key")
        body = bytes(
            byte ^ key[index % len(key)] for index, byte in enumerate(plaintext)
        )
        iv_bytes = b"\x00" * IV_SIZE
    else:
        if len(key) != AES_KEY_SIZE:
            raise ValueError("AES-256 requires a 32-byte key")
        iv_bytes = iv if iv is not None else secrets.token_bytes(IV_SIZE)
        if len(iv_bytes) != IV_SIZE:
            raise ValueError("AES-CBC requires a 16-byte IV")
        body = aes256_cbc_encrypt(plaintext, key, iv_bytes)

    header = bytearray()
    header.extend(MAGIC)
    header.append(algorithm_id)
    header.extend(b"\x00\x00\x00")
    header.extend(struct.pack("<II", len(plaintext), crc))
    header.extend(iv_bytes)
    return bytes(header) + body


def parse_payload_header(blob: bytes) -> dict:
    """Parse an SSP1 payload header without decrypting the body."""
    if len(blob) < HEADER_SIZE:
        raise ValueError("payload is shorter than the SSP1 header")
    if blob[:4] != MAGIC:
        raise ValueError("bad payload magic (expected SSP1)")
    algorithm_id = blob[4]
    if algorithm_id not in ALGORITHM_NAMES:
        raise ValueError(f"unknown algorithm id: {algorithm_id}")
    plain_size, crc = struct.unpack_from("<II", blob, 8)
    return {
        "magic": blob[:4].decode("ascii"),
        "algorithm": ALGORITHM_NAMES[algorithm_id],
        "algorithm_id": algorithm_id,
        "plain_size": plain_size,
        "crc32": crc,
        "iv": blob[16:32],
        "body": blob[HEADER_SIZE:],
        "header_size": HEADER_SIZE,
    }
