"""Unit tests for pes21_crypto and bmpes_balance helpers."""

import json
import os
import struct
import unittest

from bmpes_balance import (
    ATTRS,
    GK_ATTRS,
    OUTFIELD_ATTRS,
    PHYSICAL_ATTRS,
    apply_ovr_delta_gk,
    apply_ovr_delta_outfield,
    calc_ovr,
    extract_name,
    mv_features,
    names_match,
)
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
    @classmethod
    def setUpClass(cls) -> None:
        with open(os.path.join(HERE, "ovr_weights.json"), encoding="utf-8") as f:
            cls.weights = json.load(f)
        with open(os.path.join(HERE, "config.json"), encoding="utf-8") as f:
            cls.cfg = json.load(f)

    def test_extract_name_utf8_at_offset_54(self) -> None:
        for name in ("SILVA", "ÁLVAREZ", "ÉDER", "ŠKRTEL", "HUGO SOUZA"):
            rec = bytearray(312)
            rec[50:54] = b"XYZ!"  # simulate non-zero binary flags right before offset 54
            encoded = name.encode("utf-8")
            rec[54 : 54 + len(encoded)] = encoded
            self.assertEqual(extract_name(bytes(rec)), name)

    def test_names_match_strict(self) -> None:
        self.assertTrue(names_match("A", "RAMI", "ADIL RAMI"))
        self.assertTrue(names_match("F", "KESSIE", "FRANCK KESSIÉ"))
        self.assertTrue(names_match("LUCAS", "CHIARETTI", "LUCAS CHIARETTI"))
        self.assertTrue(names_match("", "DARLEY", "DARLEY"))

        self.assertFalse(names_match("", "EDSON", "EDSON CARIOCA"))
        self.assertFalse(names_match("RAFAEL", "CARIOCA", "EDSON CARIOCA"))
        self.assertFalse(names_match("DIEGO", "SILVA", "LUCAS SILVA"))

    def test_calc_ovr_gk_matches_pes21(self) -> None:
        attrs = {a: 55 for a in ATTRS}
        attrs.update({
            "GKAwareness": 90,
            "GKCatching": 87,
            "GKClearing": 86,
            "GKReflexes": 92,
            "GKReach": 87,
            "Jump": 70,
            "PhysicalContact": 74,
        })
        self.assertEqual(calc_ovr(0, attrs, self.weights), 80)

    def test_apply_ovr_delta_outfield_and_gk(self) -> None:
        out_attrs = {a: 80 for a in ATTRS}
        old_ovr = calc_ovr(12, out_attrs, self.weights)
        new_out, chg = apply_ovr_delta_outfield(out_attrs, 12, -5.0, self.weights, phys_scale=0.50)
        self.assertTrue(chg)
        new_ovr = calc_ovr(12, new_out, self.weights)
        self.assertAlmostEqual(new_ovr, old_ovr - 5, delta=1)
        self.assertLess(new_out["Finishing"], new_out["Speed"])
        for a in OUTFIELD_ATTRS:
            self.assertGreaterEqual(new_out[a], 40)
            self.assertLessEqual(new_out[a], 99)

        gk_attrs = {a: 55 for a in ATTRS}
        for a in GK_ATTRS:
            gk_attrs[a] = 80
        gk_attrs["Jump"] = 74
        gk_attrs["PhysicalContact"] = 74
        old_gk_ovr = calc_ovr(0, gk_attrs, self.weights)
        new_gk, gk_chg = apply_ovr_delta_gk(gk_attrs, -3.0, self.weights)
        self.assertTrue(gk_chg)
        new_gk_ovr = calc_ovr(0, new_gk, self.weights)
        self.assertAlmostEqual(new_gk_ovr, old_gk_ovr - 3, delta=1)
        for a in GK_ATTRS:
            self.assertLess(new_gk[a], gk_attrs[a])
            self.assertGreaterEqual(new_gk[a], 40)
            self.assertLessEqual(new_gk[a], 99)

    def test_config_gaussian_and_mv_keys(self) -> None:
        self.assertEqual(self.cfg["leagues"]["139"]["name"], "Paraguay")
        for tier in ("BR_A", "BR_B", "ARG", "FREE_NAT", "ROW_CLUB"):
            self.assertIn(tier, self.cfg["gaussian_targets"])
        for key in ("mv_surrogate_enabled", "mv_floor_ratio", "mv_ceiling_min_ovr_drop"):
            self.assertIn(key, self.cfg)

    def test_mv_features_clamps_extremes_without_explosion(self) -> None:
        learned_cids = [9, 10, 21]
        self.assertEqual(
            mv_features(40, 25, 2, 9, learned_cids),
            mv_features(55, 25, 2, 9, learned_cids),
        )
        self.assertEqual(
            mv_features(75, 50, 2, 9, learned_cids),
            mv_features(75, 40, 2, 9, learned_cids),
        )
        self.assertEqual(
            len(mv_features(75, 25, 2, 9, learned_cids)),
            14 + (len(learned_cids) - 1),
        )


if __name__ == "__main__":
    unittest.main()
