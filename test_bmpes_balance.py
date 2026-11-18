"""Unit tests for pes21_crypto and bmpes_balance helpers."""

import json
import os
import struct
import unittest

from bmpes_balance import drop_attr, extract_name
from pes21_crypto import (
    MASTER_KEY_PES21,
    _crypt_header,
    _rolling_key,
    _xor_long_param,
    crypt_stream,
    decrypt_pes21_bytes,
    encrypt_pes21_parts,
)

HERE = os.path.dirname(os.path.abspath(__file__))


class TestPes21Crypto(unittest.TestCase):
    def test_roundtrip_preserves_bytes_with_odd_lengths(self) -> None:
        enc_header_plain = bytes((i * 17 + 3) & 0xFF for i in range(320))
        rk = _rolling_key(enc_header_plain)

        desc = b"Test description!\x00"  # 18 bytes (rem 2)
        logo = b"\x89PNG\r\n\x1a\n123"      # 11 bytes (rem 3)
        data = bytes((i * 31) & 0xFF for i in range(1025))  # 1025 bytes (rem 1)
        serial = "ABCD1234".encode("utf-16-le")  # 16 bytes -> serial_len = 8

        file_header = bytearray(208)
        struct.pack_into("<4I", file_header, 64, len(data), len(logo), len(desc), len(serial) // 2)

        blob = b"".join([
            _crypt_header(enc_header_plain, MASTER_KEY_PES21),
            crypt_stream(_xor_long_param(rk, 208), bytes(file_header)),
            crypt_stream(_xor_long_param(rk, 0), desc),
            crypt_stream(_xor_long_param(rk, 1), logo),
            crypt_stream(_xor_long_param(rk, 2), data),
            crypt_stream(_xor_long_param(rk, 3), serial),
        ])

        parts = decrypt_pes21_bytes(blob)
        self.assertEqual(parts["data"], data)
        self.assertEqual(parts["description"], desc)
        self.assertEqual(parts["logo"], logo)
        self.assertEqual(parts["serial"], serial)
        self.assertEqual(encrypt_pes21_parts(parts), blob)


class TestBalanceHelpers(unittest.TestCase):
    def test_drop_attr_monotonic_for_all_tiers(self) -> None:
        with open(os.path.join(HERE, "config.json"), encoding="utf-8") as f:
            tier_drops = json.load(f)["tier_drops"]

        for tier, rules in tier_drops.items():
            for scale in (1.0, 0.5, 0.4):
                for age in (18, 25):
                    prev = 0
                    for val in range(40, 100):
                        cur = drop_attr(val, age, rules, scale=scale)
                        self.assertGreaterEqual(
                            cur, prev, f"Monotonicity broken for {tier} scale={scale} age={age} at val={val}: {prev} -> {cur}"
                        )
                        self.assertGreaterEqual(cur, 40)
                        self.assertLessEqual(cur, val)
                        prev = cur

    def test_extract_name_utf8(self) -> None:
        for name in ("SILVA", "ÁLVAREZ", "ÉDER", "ŠKRTEL"):
            rec = bytearray(312)
            encoded = name.encode("utf-8")
            rec[70 : 70 + len(encoded)] = encoded
            self.assertEqual(extract_name(bytes(rec)), name)


if __name__ == "__main__":
    unittest.main()
