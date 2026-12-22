import struct
import sys
import unittest
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "builder"))

from shellstream import crypto


FIPS_KEY = bytes.fromhex(
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
)
FIPS_PLAINTEXT = bytes.fromhex("00112233445566778899aabbccddeeff")
FIPS_CIPHERTEXT = bytes.fromhex("8ea2b7ca516745bfeafc49904b496089")

NIST_KEY = bytes.fromhex(
    "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4"
)
NIST_IV = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
NIST_PLAINTEXT = bytes.fromhex(
    "6bc1bee22e409f96e93d7e117393172a"
    "ae2d8a571e03ac9c9eb76fac45af8e51"
    "30c81c46a35ce411e5fbc1191a0a52ef"
    "f69f2445df4f9b17ad2b417be66c3710"
)
NIST_CIPHERTEXT = bytes.fromhex(
    "f58c4c04d6e5f1ba779eabfb5f7bfbd6"
    "9cfc4e967edb808d679f777bc6702c7d"
    "39f23369a9d9bacfa530e26304231461"
    "b2eb05e2c39be9fcda6c19078c6a9d1b"
)


class CryptoTest(unittest.TestCase):
    def test_sbox_known_values(self):
        self.assertEqual(crypto.SBOX[0x00], 0x63)
        self.assertEqual(crypto.SBOX[0x01], 0x7C)
        self.assertEqual(crypto.SBOX[0x53], 0xED)
        self.assertEqual(crypto.SBOX[0xFF], 0x16)

    def test_aes256_fips197_block(self):
        encrypted = crypto.aes256_cbc_encrypt_pure(
            FIPS_PLAINTEXT, FIPS_KEY, b"\x00" * 16
        )
        self.assertEqual(encrypted, FIPS_CIPHERTEXT)
        self.assertEqual(
            crypto.aes256_cbc_encrypt(FIPS_PLAINTEXT, FIPS_KEY, b"\x00" * 16),
            FIPS_CIPHERTEXT,
        )

    def test_aes256_cbc_nist_vector(self):
        self.assertEqual(
            crypto.aes256_cbc_encrypt_pure(NIST_PLAINTEXT, NIST_KEY, NIST_IV),
            NIST_CIPHERTEXT,
        )
        self.assertEqual(
            crypto.aes256_cbc_encrypt(NIST_PLAINTEXT, NIST_KEY, NIST_IV),
            NIST_CIPHERTEXT,
        )

    def test_pack_none(self):
        plaintext = b"\x90\x90\xc3"
        blob = crypto.pack_payload(plaintext, "none", b"")
        self.assertEqual(len(blob), crypto.HEADER_SIZE + len(plaintext))
        info = crypto.parse_payload_header(blob)
        self.assertEqual(info["algorithm"], "none")
        self.assertEqual(info["plain_size"], len(plaintext))
        self.assertEqual(info["crc32"], zlib.crc32(plaintext) & 0xFFFFFFFF)
        self.assertEqual(info["iv"], b"\x00" * 16)
        self.assertEqual(info["body"], plaintext)

    def test_pack_xor_roundtrip(self):
        plaintext = bytes(range(256)) * 3
        key = b"\x11\x22\x33\x44\x55"
        blob = crypto.pack_payload(plaintext, "xor", key)
        info = crypto.parse_payload_header(blob)
        self.assertEqual(info["algorithm"], "xor")
        self.assertEqual(info["plain_size"], len(plaintext))
        self.assertEqual(info["crc32"], zlib.crc32(plaintext) & 0xFFFFFFFF)
        body = info["body"]
        decrypted = bytes(
            byte ^ key[index % len(key)] for index, byte in enumerate(body)
        )
        self.assertEqual(decrypted, plaintext)

    def test_pack_aes_known_iv(self):
        plaintext = NIST_PLAINTEXT[:16]
        blob = crypto.pack_payload(plaintext, "aes", NIST_KEY, iv=NIST_IV)
        info = crypto.parse_payload_header(blob)
        self.assertEqual(info["algorithm"], "aes")
        self.assertEqual(info["plain_size"], len(plaintext))
        self.assertEqual(info["iv"], NIST_IV)
        self.assertEqual(info["body"], NIST_CIPHERTEXT[:16])

    def test_pack_aes_padding_and_header(self):
        plaintext = b"A" * 17
        key = bytes(range(32))
        blob = crypto.pack_payload(plaintext, "aes", key)
        info = crypto.parse_payload_header(blob)
        self.assertEqual(len(info["body"]), 32)
        self.assertEqual(info["plain_size"], 17)
        header = blob[: crypto.HEADER_SIZE]
        self.assertEqual(header[:4], b"SSP1")
        self.assertEqual(header[4], crypto.ALG_AES)
        self.assertEqual(header[5:8], b"\x00\x00\x00")
        size, crc = struct.unpack_from("<II", header, 8)
        self.assertEqual(size, 17)
        self.assertEqual(crc, zlib.crc32(plaintext) & 0xFFFFFFFF)

    def test_pack_validation_errors(self):
        with self.assertRaises(ValueError):
            crypto.pack_payload(b"", "none", b"")
        with self.assertRaises(ValueError):
            crypto.pack_payload(b"x", "rot13", b"key")
        with self.assertRaises(ValueError):
            crypto.pack_payload(b"x", "aes", b"short")
        with self.assertRaises(ValueError):
            crypto.pack_payload(b"x", "xor", b"")
        with self.assertRaises(ValueError):
            crypto.pack_payload(b"x", "aes", bytes(32), iv=b"short")

    def test_parse_header_errors(self):
        with self.assertRaises(ValueError):
            crypto.parse_payload_header(b"short")
        with self.assertRaises(ValueError):
            crypto.parse_payload_header(b"NOPE" + bytes(60))

    def test_generate_key_lengths(self):
        self.assertEqual(len(crypto.generate_key("aes")), 32)
        self.assertEqual(len(crypto.generate_key("xor")), 16)
        self.assertEqual(crypto.generate_key("none"), b"")
        with self.assertRaises(ValueError):
            crypto.generate_key("bogus")


if __name__ == "__main__":
    unittest.main()
