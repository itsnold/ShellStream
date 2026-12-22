import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "builder"))

from shellstream.codegen import decode_wide, generate_config_header
from shellstream.model import (
    BuildConfig,
    ConfigError,
    parse_header_arg,
    parse_hex_key,
)


def _array_values(header: str, name: str) -> list[int]:
    match = re.search(rf"\b{name}\[\] = \{{(.*?)\}};", header, re.S)
    if not match:
        raise AssertionError(f"array {name} not found")
    return [int(token, 0) for token in re.findall(r"0x[0-9a-fA-F]+", match.group(1))]


class CodegenTest(unittest.TestCase):
    def _config(self, **overrides) -> BuildConfig:
        values = dict(
            host="10.20.30.40",
            port=8443,
            path="/stage/payload.bin",
            https=True,
            user_agent="TestAgent/1.0",
            header_name="X-Token",
            header_value="s3cret-value",
            encryption="aes",
            key=bytes(range(32)),
            method="spawn",
            target_process=r"C:\Windows\System32\notepad.exe",
            retry_delay_ms=2500,
            max_attempts=7,
        )
        values.update(overrides)
        return BuildConfig(**values).resolved()

    def test_header_roundtrip(self):
        config = self._config()
        header = generate_config_header(config, str_key=0x5A)
        str_key = int(re.search(r"kStrKey = 0x([0-9a-f]{2});", header).group(1), 16)
        self.assertEqual(str_key, 0x5A)

        for field_name, attr in (
            ("Host", "host"),
            ("Path", "path"),
            ("UserAgent", "user_agent"),
            ("HeaderName", "header_name"),
            ("HeaderValue", "header_value"),
            ("TargetProcess", "target_process"),
        ):
            encoded = _array_values(header, f"k{field_name}")
            length = int(
                re.search(rf"k{field_name}Len = (\d+);", header).group(1)
            )
            self.assertEqual(length, len(encoded))
            self.assertEqual(decode_wide(encoded, str_key), getattr(config, attr))

        key_encoded = _array_values(header, "kKeyEnc")
        key_length = int(re.search(r"kKeyLen = (\d+);", header).group(1))
        self.assertEqual(key_length, len(config.key))
        decoded_key = bytes(value ^ str_key for value in key_encoded)
        self.assertEqual(decoded_key, config.key)

        self.assertIn("kPort = 8443;", header)
        self.assertIn("kHttps = true;", header)
        self.assertIn("kEncryptionAlgo = 2;", header)
        self.assertIn("kExecMethod = 2;", header)
        self.assertIn("kRetryDelayMs = 2500;", header)
        self.assertIn("kMaxAttempts = 7;", header)

    def test_strings_are_not_plaintext(self):
        config = self._config(host="unique-host-marker.example")
        header = generate_config_header(config, str_key=0x33)
        self.assertNotIn("unique-host-marker.example", header)
        self.assertNotIn("TestAgent/1.0", header)
        self.assertNotIn("s3cret-value", header)

    def test_empty_optional_fields(self):
        config = self._config(
            header_name="", header_value="", encryption="none", key=b""
        )
        header = generate_config_header(config, str_key=0x01)
        self.assertIn("kHeaderNameLen = 0;", header)
        self.assertIn("kHeaderValueLen = 0;", header)
        self.assertEqual(_array_values(header, "kKeyEnc"), [0])
        self.assertIn("kKeyLen = 0;", header)
        self.assertIn("kEncryptionAlgo = 0;", header)
        self.assertIn("kExecMethod = 2;", header)

    def test_unicode_roundtrip(self):
        config = self._config(header_value="tökén-\U0001f600")
        header = generate_config_header(config, str_key=0x7F)
        encoded = _array_values(header, "kHeaderValue")
        self.assertEqual(decode_wide(encoded, 0x7F), "tökén-\U0001f600")

    def test_header_requires_resolved_key(self):
        config = BuildConfig(host="example.com", encryption="aes", key=None)
        with self.assertRaises(ValueError):
            generate_config_header(config)


class ModelTest(unittest.TestCase):
    def test_parse_hex_key(self):
        self.assertEqual(parse_hex_key("00ff 10"), b"\x00\xff\x10")
        self.assertEqual(parse_hex_key("0xDEADBEEF"), b"\xde\xad\xbe\xef")
        self.assertEqual(parse_hex_key(""), b"")
        with self.assertRaises(ConfigError):
            parse_hex_key("zz")

    def test_parse_header_arg(self):
        self.assertEqual(parse_header_arg("X-Token: abc:def"), ("X-Token", "abc:def"))
        with self.assertRaises(ConfigError):
            parse_header_arg("NoColon")
        with self.assertRaises(ConfigError):
            parse_header_arg(": value")

    def test_validation(self):
        BuildConfig(host="example.com").validate()
        bad_configs = [
            BuildConfig(host=""),
            BuildConfig(host="bad host"),
            BuildConfig(port=0),
            BuildConfig(port=70000),
            BuildConfig(path="nope"),
            BuildConfig(path="/bad path"),
            BuildConfig(encryption="bogus"),
            BuildConfig(encryption="aes", key=b"short"),
            BuildConfig(encryption="xor", key=b""),
            BuildConfig(header_name="X-Test"),
            BuildConfig(header_name="Bad Name", header_value="x"),
            BuildConfig(header_value="line\r\nbreak", header_name="X-Test"),
            BuildConfig(method="bogus"),
            BuildConfig(method="spawn", target_process=""),
            BuildConfig(retry_delay_ms=50),
            BuildConfig(max_attempts=-1),
            BuildConfig(user_agent=""),
        ]
        for config in bad_configs:
            with self.assertRaises(ConfigError):
                config.validate()

    def test_resolved_generates_key(self):
        aes_config = BuildConfig(host="example.com", encryption="aes").resolved()
        self.assertEqual(len(aes_config.key), 32)
        xor_config = BuildConfig(host="example.com", encryption="xor").resolved()
        self.assertEqual(len(xor_config.key), 16)
        none_config = BuildConfig(
            host="example.com", encryption="none", key=b"ignored"
        ).resolved()
        self.assertEqual(none_config.key, b"")

    def test_public_dict_hides_secrets(self):
        config = BuildConfig(
            host="example.com",
            header_name="X-Token",
            header_value="super-secret",
            key=b"k" * 32,
        )
        public = config.public_dict()
        self.assertNotIn("key", public)
        self.assertNotIn("header_value", public)
        self.assertNotIn("super-secret", repr(public))
        self.assertNotIn("kkkk", repr(public))
        self.assertEqual(public["key_bytes"], 32)
        self.assertTrue(public["uses_custom_header"])


if __name__ == "__main__":
    unittest.main()
