"""Unit tests for pes21_crypto and bmpes_balance helpers."""

import json
import os
import struct
import tempfile
import unittest

from klashman_tactics import (
    ALIASES,
    inject_single_team_tactics,
    match_klashman_files,
    norm_team_name,
    permute_starting_xi,
)
from sider_sync import patch_sider_ini_text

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


def _make_tactics_record(tid: int, f1_pos: list[int], xi: list[int], fill_byte: int = 0x11) -> bytearray:
    rec = bytearray(628)
    struct.pack_into("<I", rec, 0, tid)
    for p_off in (4, 164, 324):
        rec[p_off : p_off + 11] = bytes(f1_pos)
        rec[p_off + 11 : p_off + 13] = b"\x03\x34"
        rec[p_off + 33 : p_off + 44] = bytes(f1_pos)
        rec[p_off + 66 : p_off + 77] = bytes(f1_pos)
        rec[p_off + 140 : p_off + 145] = bytes([fill_byte & 0x0A] * 5)
    rec[160] = 1
    rec[484:495] = bytes(xi)
    rec[495:524] = bytes((11 + i) & 0x3F for i in range(29))
    rec[524:534] = bytes([xi[1], xi[2], xi[3], xi[1], xi[2], xi[3], 255, 255, 255, xi[0]])
    rec[536:538] = bytes([1, 1]) if tid >= 100 else bytes([0, 0])
    return rec


class TestKlashmanTactics(unittest.TestCase):
    def test_norm_and_aliases(self) -> None:
        self.assertEqual(norm_team_name("BRØNDBY"), norm_team_name("Brondby IF"))
        self.assertEqual(ALIASES.get(norm_team_name("FC Kbenhavn")), norm_team_name("KØBENHAVN"))
        self.assertEqual(ALIASES.get(norm_team_name("Brazil")), norm_team_name("BRASIL"))
        self.assertEqual(ALIASES.get(norm_team_name("Netherlands")), norm_team_name("HOLANDA"))
        self.assertEqual(ALIASES.get(norm_team_name("Eintracht Frankfurt")), norm_team_name("EINTRACH FRANKFURT"))
        self.assertEqual(ALIASES.get(norm_team_name("FC Union Berlin")), norm_team_name("UNION BERLINER"))
        self.assertEqual(ALIASES.get(norm_team_name("Vitoria Sport Clube")), norm_team_name("VITORIA GUIMARAES"))

        with tempfile.TemporaryDirectory() as tmpdir:
            for fname in (
                "111-Deportivo La Coruna.PES2021_tactics",
                "1013-Kuwait.PES2021_tactics",
                "10-Netherlands.PES2021_tactics",
                "226-Eintracht Frankfurt.PES2021_tactics",
            ):
                with open(os.path.join(tmpdir, fname), "wb") as f:
                    f.write(bytes(_make_tactics_record(1, [0, 1, 1, 2, 3, 4, 5, 6, 7, 8, 12], list(range(11)))))

            bmpes_teams = {
                10: "HOLANDA",
                111: "SEATTLE SOUNDERS",
                1013: "NOVA CALEDÔNIA",
                2356: "EINTRACH FRANKFURT",
            }
            tact_offsets = {tid: tid * 628 for tid in bmpes_teams}
            matched, skipped = match_klashman_files(tmpdir, bmpes_teams, tact_offsets)

            matched_map = {m["bmpes_tid"]: m for m in matched}
            self.assertEqual(set(matched_map.keys()), {10, 2356})
            self.assertEqual(matched_map[10]["kind"], "exact")
            self.assertEqual(matched_map[2356]["kind"], "remap")
            self.assertNotIn(111, matched_map)
            self.assertNotIn(1013, matched_map)
            self.assertEqual(len(skipped), 2)

    def test_permute_starting_xi_real_madrid_and_3cb(self) -> None:
        # Real Madrid slot order swap:
        # BMPES: [GK, CB, CB, RB, LB, CMF, DMF, AMF, RWF, LWF, CF]
        # KLASH: [GK, DMF, CB, CB, AMF, CMF, RB, LB, RWF, LWF, CF]
        b_pos_rm = [0, 1, 1, 3, 2, 5, 4, 8, 10, 9, 12]
        k_pos_rm = [0, 4, 1, 1, 8, 5, 3, 2, 10, 9, 12]
        old_xi_rm = [0, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19]
        b_rec_rm = _make_tactics_record(109, b_pos_rm, old_xi_rm)
        k_rec_rm = _make_tactics_record(109, k_pos_rm, [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10])

        new_xi_rm = permute_starting_xi(bytes(b_rec_rm), bytes(k_rec_rm))
        # Expect: slot1=DMF(15), slot2..3={10,11}, slot4=AMF(16), slot5=CMF(14), slot6=RB(12), slot7=LB(13), 8=17, 9=18, 10=19
        self.assertEqual(new_xi_rm[0], 0)
        self.assertEqual(new_xi_rm[1], 15)
        self.assertEqual(set(new_xi_rm[2:4]), {10, 11})
        self.assertEqual(new_xi_rm[4], 16)
        self.assertEqual(new_xi_rm[5], 14)
        self.assertEqual(new_xi_rm[6], 12)
        self.assertEqual(new_xi_rm[7], 13)
        self.assertEqual(new_xi_rm[8:11], [17, 18, 19])
        self.assertEqual(sorted(new_xi_rm), sorted(old_xi_rm))

        # Chelsea 4-back -> 3-CB shift: verify invariants & no winger/CF gets forced into CB
        b_pos_ch = [0, 1, 1, 3, 2, 4, 5, 8, 10, 9, 12]
        k_pos_ch = [0, 1, 1, 1, 3, 2, 4, 4, 8, 8, 12]
        old_xi_ch = [5, 1, 2, 3, 4, 6, 7, 8, 9, 10, 11]
        b_rec_ch = _make_tactics_record(102, b_pos_ch, old_xi_ch)
        k_rec_ch = _make_tactics_record(102, k_pos_ch, list(range(11)))
        new_xi_ch = permute_starting_xi(bytes(b_rec_ch), bytes(k_rec_ch))
        self.assertEqual(new_xi_ch[0], 5)
        self.assertEqual(sorted(new_xi_ch), sorted(old_xi_ch))
        # CF (sq 11) stays at CF (slot 10), and wingers (9, 10) never land on CB (slots 1..3)
        self.assertEqual(new_xi_ch[10], 11)
        self.assertTrue({9, 10}.isdisjoint(set(new_xi_ch[1:4])))

    def test_inject_preserves_invariants_and_remaps_targeted_adv_instr(self) -> None:
        b_pos = [0, 1, 1, 3, 2, 5, 4, 8, 10, 9, 12]
        k_pos = [0, 4, 1, 1, 8, 5, 3, 2, 10, 9, 12]
        old_xi = [2, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19]
        b_rec = _make_tactics_record(2356, b_pos, old_xi, fill_byte=0x03)
        k_rec = _make_tactics_record(226, k_pos, [0, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29], fill_byte=0x09)
        # P1 AdvInstr slot 0: targeted instr=10 on Klashman XI slot 8 (k_sq=27 -> RWF -> BMPES sq 17)
        struct.pack_into("<II", k_rec, 112, 10, 0xFFFFFF00 | 27)
        # P1 AdvInstr slot 1: stale targeted instr=15 targeting k_sq=35 (not in Klashman Starting XI)
        struct.pack_into("<II", k_rec, 120, 15, 0xFFFFFF00 | 35)
        # P1 AdvInstr slot 2: team-wide instr=6 (arg=0)
        struct.pack_into("<II", k_rec, 128, 6, 0)

        out, info = inject_single_team_tactics(bytes(b_rec), bytes(k_rec))

        # Preserve tid, bench, captains/set-pieces, padding
        self.assertEqual(out[0:4], b_rec[0:4])
        self.assertEqual(out[495:524], b_rec[495:524])
        self.assertEqual(out[524:534], b_rec[524:534])
        self.assertEqual(out[540:628], b_rec[540:628])

        # Sliders and support flags come from Klashman
        self.assertEqual(out[144:149], k_rec[144:149])
        self.assertEqual(out[534:540], k_rec[534:540])

        # Remapped AdvInstr: k_sq=27 was formation slot 8 (RWF), BMPES RWF is sq=17
        instr0, arg0 = struct.unpack_from("<II", out, 112)
        self.assertEqual((instr0, arg0), (10, 0xFFFFFF00 | 17))
        # Stale bench targeted AdvInstr cleared safely
        instr1, arg1 = struct.unpack_from("<II", out, 120)
        self.assertEqual((instr1, arg1), (0, 0xFFFFFF00))
        # Team-wide instruction preserved
        instr2, arg2 = struct.unpack_from("<II", out, 128)
        self.assertEqual((instr2, arg2), (6, 0))
        self.assertEqual(info["adv_remapped"], 1)
        self.assertEqual(info["adv_cleared"], 1)


class TestSiderSync(unittest.TestCase):
    SAMPLE_INI = (
        "[sider]\r\n"
        "lua.enabled = 0\r\n"
        "luajit.ext.enabled = 0\r\n"
        'cpk.root = ".\\livecpk\\New Model_Global"\r\n'
        'cpk.root = ".\\livecpk\\Global Model Final"\r\n'
        'cpk.root = ".\\BMPES\\Servidor de Jogadores\\Skins"\r\n'
        'cpk.root = ".\\BMPES\\Servidor de gramados"\r\n'
        'lua.module = "lib\\nesalib.lua"\r\n'
        'lua.module = "AI_Tweaks.lua"\r\n'
        'lua.module = "Servidor de Uniformes KITSERVER.lua"\r\n'
        'lua.module = "SomeOther.lua"\r\n'
    )

    SAMPLE_MODS = {
        "disable_cpk_roots": [
            ".\\livecpk\\New Model_Global",
            ".\\livecpk\\Global Model Final",
        ],
        "disable_lua_modules": [
            "AI_Tweaks.lua",
        ],
        "cpk_roots": [
            {
                "position": "before",
                "anchor": ".\\BMPES\\Servidor de Jogadores\\Skins",
                "entries": [
                    ".\\livecpk\\Add-On\\New Model_Global",
                    ".\\livecpk\\Los Cats - MOD Cabelos",
                ],
            },
            {
                "position": "before",
                "anchor": ".\\BMPES\\Servidor de gramados",
                "entries": [".\\livecpk\\real turf"],
            },
        ],
        "lua_modules": [
            {
                "position": "after",
                "anchor": "lib\\nesalib.lua",
                "entries": ["Dynamic_Difficulty.lua", "cloth-fx.lua"],
            },
            {
                "position": "after",
                "anchor": "Servidor de Uniformes KITSERVER.lua",
                "entries": ["kitglobal.lua"],
            },
            {
                "position": "end",
                "anchor": None,
                "entries": ["BALFullControl_blue41.lua"],
            },
        ],
    }

    def test_patch_orders_disables_and_preserves_crlf(self):
        patched, stats = patch_sider_ini_text(self.SAMPLE_INI, self.SAMPLE_MODS, game_dir=None)
        self.assertTrue(stats["changed"])
        self.assertEqual(stats["lua_flags_updated"], 2)
        self.assertEqual(stats["disabled_cpk"], 2)
        self.assertEqual(stats["added_cpk"], 3)
        self.assertEqual(stats["added_lua"], 4)
        self.assertEqual(stats["disabled_lua"], 1)
        self.assertIn("\r\n", patched)
        self.assertNotIn("\n\n", patched)
        self.assertTrue(patched.endswith("\r\n"))

        lines = patched.splitlines()
        self.assertIn("lua.enabled = 1", lines)
        self.assertIn("luajit.ext.enabled = 1", lines)
        self.assertIn(';cpk.root = ".\\livecpk\\New Model_Global"', lines)
        self.assertIn(';cpk.root = ".\\livecpk\\Global Model Final"', lines)
        self.assertIn(';lua.module = "AI_Tweaks.lua"', lines)

        # Verify anchor ordering
        self.assertLess(
            lines.index('cpk.root = ".\\livecpk\\Add-On\\New Model_Global"'),
            lines.index('cpk.root = ".\\livecpk\\Los Cats - MOD Cabelos"'),
        )
        self.assertLess(
            lines.index('cpk.root = ".\\livecpk\\Los Cats - MOD Cabelos"'),
            lines.index('cpk.root = ".\\BMPES\\Servidor de Jogadores\\Skins"'),
        )
        self.assertLess(
            lines.index('cpk.root = ".\\livecpk\\real turf"'),
            lines.index('cpk.root = ".\\BMPES\\Servidor de gramados"'),
        )
        self.assertEqual(
            lines.index('lua.module = "lib\\nesalib.lua"') + 1,
            lines.index('lua.module = "Dynamic_Difficulty.lua"'),
        )
        self.assertEqual(
            lines.index('lua.module = "Dynamic_Difficulty.lua"') + 1,
            lines.index('lua.module = "cloth-fx.lua"'),
        )
        self.assertEqual(
            lines.index('lua.module = "Servidor de Uniformes KITSERVER.lua"') + 1,
            lines.index('lua.module = "kitglobal.lua"'),
        )
        self.assertEqual(lines[-1], 'lua.module = "BALFullControl_blue41.lua"')

    def test_idempotent_second_pass(self):
        first, _ = patch_sider_ini_text(self.SAMPLE_INI, self.SAMPLE_MODS, game_dir=None)
        second, stats2 = patch_sider_ini_text(first, self.SAMPLE_MODS, game_dir=None)
        self.assertEqual(first, second)
        self.assertFalse(stats2["changed"])
        self.assertEqual(stats2["added_cpk"], 0)
        self.assertEqual(stats2["disabled_cpk"], 0)
        self.assertEqual(stats2["added_lua"], 0)
        self.assertEqual(stats2["disabled_lua"], 0)
        self.assertEqual(stats2["already_present"], 7)

    def test_skips_missing_files_on_disk(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            os.makedirs(os.path.join(tmpdir, "livecpk", "Add-On", "New Model_Global"))
            os.makedirs(os.path.join(tmpdir, "modules"))
            with open(os.path.join(tmpdir, "modules", "Dynamic_Difficulty.lua"), "w", encoding="utf-8") as f:
                f.write("-- ok\n")

            patched, stats = patch_sider_ini_text(self.SAMPLE_INI, self.SAMPLE_MODS, game_dir=tmpdir)
            self.assertEqual(stats["added_cpk"], 1)
            self.assertEqual(stats["added_lua"], 1)
            self.assertIn('.\\livecpk\\Add-On\\New Model_Global', patched)
            self.assertNotIn('.\\livecpk\\Los Cats - MOD Cabelos', patched)
            self.assertIn('Dynamic_Difficulty.lua', patched)
            self.assertNotIn('cloth-fx.lua', patched)
            self.assertIn('.\\livecpk\\Los Cats - MOD Cabelos', stats["missing_on_disk"])
            self.assertIn('cloth-fx.lua', stats["missing_on_disk"])

    def test_config_sider_mods_has_f4l_and_evolve_gk(self):
        with open(os.path.join(HERE, "config.json"), encoding="utf-8") as f:
            cfg = json.load(f)
        sider_mods = cfg["sider_mods"]

        f4l_groups = [
            g for g in sider_mods["cpk_roots"]
            if ".\\livecpk\\F4L_REALISTIC_GAMEPLAY" in g.get("entries", [])
        ]
        self.assertEqual(len(f4l_groups), 1)
        self.assertEqual(f4l_groups[0]["position"], "before")
        self.assertEqual(f4l_groups[0]["anchor"], ".\\BMPES\\Servidor de Jogabilidade")

        all_cpk_entries = [
            e for g in sider_mods["cpk_roots"] for e in g.get("entries", [])
        ]
        self.assertNotIn(".\\livecpk\\FL27Dribbling", all_cpk_entries)
        self.assertIn(".\\livecpk\\FL27Dribbling", sider_mods.get("disable_cpk_roots", []))

        all_lua_entries = [
            e for g in sider_mods["lua_modules"] for e in g.get("entries", [])
        ]
        for mod in (
            "Evolve_GK_Mod_V1.lua",
            "referee_strictness.lua",
            "handball.lua",
            "RealAddedTime.lua",
            "KickoffToss.lua",
            "noregens.lua",
            "MatchFocus.lua",
            "ExPlayerBoo.lua",
        ):
            self.assertIn(mod, all_lua_entries)
        self.assertEqual(len(cfg.get("tactics_archetypes", {})), 20)
        for disabled_mod in (
            "AI_Tweaks.lua",
            "FL27Dribbling.lua",
            "FL27AITakeOns.lua",
            "OptimizedRealism\\OptimizedRealism.lua",
        ):
            self.assertIn(disabled_mod, sider_mods.get("disable_lua_modules", []))
            self.assertNotIn(disabled_mod, all_lua_entries)
        for restored_bmpes_mod in ("MOD_MENU_SEM_LOBBIES.lua", "MenuServer.lua"):
            self.assertNotIn(restored_bmpes_mod, sider_mods.get("disable_lua_modules", []))
        self.assertNotIn(".\\BMPES\\Servidor de Menus", sider_mods.get("disable_cpk_roots", []))
        self.assertNotIn("NoCatchUp.lua", all_lua_entries)

    def test_match_klashman_files_archetypes_do_not_override_exact(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            for fname in (
                "101-Arsenal FC.PES2021_tactics",
                "172-Atletico Madrid.PES2021_tactics",
                "258-Athletic Bilbao.PES2021_tactics",
            ):
                with open(os.path.join(tmpdir, fname), "wb") as f:
                    f.write(b"\x00" * 628)

            bmpes_teams = {
                101: "ARSENAL",
                1247: "CORINTHIANS",
                137: "PALMEIRAS",
            }
            tact_offsets = {101: 0, 1247: 628, 137: 1256}
            archetypes = {
                "ARSENAL": "172-Atletico Madrid.PES2021_tactics",  # must NOT override exact
                "CORINTHIANS": "258-Athletic Bilbao.PES2021_tactics",
                "PALMEIRAS": "172-Atletico Madrid.PES2021_tactics",
            }
            matched, skipped = match_klashman_files(
                tmpdir, bmpes_teams, tact_offsets, archetype_map=archetypes
            )
            by_tid = {m["bmpes_tid"]: m for m in matched}
            self.assertEqual(len(matched), 3)
            self.assertEqual(len(skipped), 2)
            self.assertTrue(all(s["reason"] == "unmatched" for s in skipped))
            self.assertEqual(by_tid[101]["kind"], "exact")
            self.assertTrue(by_tid[101]["path"].endswith("101-Arsenal FC.PES2021_tactics"))
            self.assertEqual(by_tid[1247]["kind"], "archetype")
            self.assertTrue(by_tid[1247]["path"].endswith("258-Athletic Bilbao.PES2021_tactics"))
            self.assertEqual(by_tid[137]["kind"], "archetype")
            self.assertTrue(by_tid[137]["path"].endswith("172-Atletico Madrid.PES2021_tactics"))


if __name__ == "__main__":
    unittest.main()
