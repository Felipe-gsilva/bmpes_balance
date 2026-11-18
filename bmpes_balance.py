"""Patch-agnostic global rebalancer for BMPES (EDIT00000000 + Player.bin)."""

import argparse
import datetime
import hashlib
import json
import os
import shutil
import statistics
import struct
import zlib

from pes21_crypto import decrypt_pes21_bytes, encrypt_pes21_parts

HERE = os.path.dirname(os.path.abspath(__file__))

ATTRS = [
    "OffensiveAwareness", "BallControl", "Dribbling", "TightPossession",
    "LowPass", "LoftedPass", "Finishing", "Heading", "PlaceKicking", "Curl",
    "Speed", "Acceleration", "KickingPower", "Jump", "PhysicalContact",
    "Balance", "Stamina", "DefensiveAwareness", "BallWinning", "Aggression",
    "GKAwareness", "GKCatching", "GKClearing", "GKReflexes", "GKReach",
]
OUTFIELD_ATTRS = ATTRS[:20]
PHYSICAL_ATTRS = {"Speed", "Acceleration", "Stamina", "Jump", "PhysicalContact", "Balance"}
GK_ATTRS = {"GKAwareness", "GKCatching", "GKClearing", "GKReflexes", "GKReach"}
BITS = {
    "OffensiveAwareness": 112, "BallControl": 119, "TightPossession": 128,
    "LowPass": 135, "LoftedPass": 142, "Finishing": 149,
    "PlaceKicking": 160, "Curl": 167, "Speed": 174, "Acceleration": 181,
    "Jump": 192, "PhysicalContact": 199, "Balance": 206, "Stamina": 213,
    "BallWinning": 224, "Aggression": 231, "GKAwareness": 238, "GKCatching": 245,
    "GKReach": 256, "DefensiveAwareness": 288, "GKClearing": 295,
    "Heading": 302, "Dribbling": 320, "GKReflexes": 358, "KickingPower": 365,
}
GK_SKILLS = {28, 29, 30, 31, 32}
TRICK_SHOOT_SKILLS = {1, 2, 3, 4, 5, 6, 11, 12, 13, 14, 15, 16, 17}


def set_bits(raw_int: int, bit_offset: int, width: int, value: int) -> int:
    mask = ((1 << width) - 1) << bit_offset
    return (raw_int & ~mask) | ((value & ((1 << width) - 1)) << bit_offset)


def calc_ovr(pos: int, attrs: dict[str, int], weights: dict[str, list[float]]) -> int:
    if pos == 0:
        return round(
            0.25 * attrs["GKAwareness"] + 0.20 * attrs["GKCatching"]
            + 0.15 * attrs["GKClearing"] + 0.25 * attrs["GKReflexes"] + 0.15 * attrs["GKReach"]
        )
    w = weights.get(str(pos), weights["5"])
    return max(40, min(99, round(sum(attrs[a] * w[i] for i, a in enumerate(ATTRS)) + w[-1])))


def drop_attr(val: int, age: int, rules: list[list[int]], scale: float = 1.0) -> int:
    """Apply a monotonically non-decreasing attribute drop using linear interpolation."""
    if not rules or scale <= 0.0:
        return val
    # rules are sorted descending by threshold: [[t_max, d_max], ..., [t_min, d_min]]
    pts = sorted((int(t), float(d)) for t, d in rules)
    t_min, d_min = pts[0]
    t_floor = t_min - max(4, int(round(d_min)) + 1)
    if val <= t_floor:
        return val

    anchors = [(t_floor, 0.0)] + pts
    if val >= anchors[-1][0]:
        d_raw = anchors[-1][1]
    else:
        d_raw = 0.0
        for (t0, d0), (t1, d1) in zip(anchors, anchors[1:]):
            if t0 <= val <= t1:
                frac = (val - t0) / (t1 - t0) if t1 > t0 else 0.0
                d_raw = d0 + frac * (d1 - d0)
                break

    d = round(d_raw * scale)
    if age <= 20 and d >= 2:
        d -= 1
    return max(40, min(99, val - d))


def heuristic_mv_eur(ovr: int, age: int, league_mult: float) -> int:
    if ovr >= 88:
        base_eur = 70_000_000 + (ovr - 88) * 15_000_000
    elif ovr >= 83:
        base_eur = 35_000_000 + (ovr - 83) * 7_000_000
    elif ovr >= 78:
        base_eur = 14_000_000 + (ovr - 78) * 4_200_000
    elif ovr >= 74:
        base_eur = 5_000_000 + (ovr - 74) * 2_250_000
    elif ovr >= 68:
        base_eur = 1_200_000 + (ovr - 68) * 630_000
    else:
        base_eur = 200_000 + max(0, ovr - 58) * 100_000

    if age <= 19:
        age_mult = 1.55
    elif age <= 21:
        age_mult = 1.45
    elif age <= 23:
        age_mult = 1.25
    elif age <= 27:
        age_mult = 1.00
    elif age <= 30:
        age_mult = 0.70
    elif age <= 33:
        age_mult = 0.42
    else:
        age_mult = 0.22

    eur = int(round((base_eur * age_mult * league_mult) / 50_000) * 50_000)
    return max(50_000, min(180_000_000, eur))


def extract_name(chunk: bytes) -> str:
    """Extract UTF-8 player name from a 312-byte EDIT player record."""
    for k in range(50, 200):
        b = chunk[k]
        if (65 <= b <= 90) or (97 <= b <= 122) or (0xC2 <= b <= 0xF4):
            s = chunk[k:].split(b"\x00", 1)[0].decode("utf-8", "ignore")
            if s and s[0].isalpha():
                return s
    return ""


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def atomic_write_bytes(path: str, data: bytes) -> None:
    tmp_path = f"{path}.tmp"
    with open(tmp_path, "wb") as f:
        f.write(data)
    os.replace(tmp_path, path)


def main() -> None:
    ap = argparse.ArgumentParser(description="BMPES patch-agnostic rebalancer")
    ap.add_argument("--config", default=os.path.join(HERE, "config.json"))
    ap.add_argument("--overrides", default=os.path.join(HERE, "overrides.json"))
    ap.add_argument("--edit", help="Override EDIT00000000 path")
    ap.add_argument("--pesdb", help="Override pesdb directory")
    ap.add_argument("--apply", action="store_true", help="Write changes (creates .bak backups)")
    ap.add_argument("--dry-run", action="store_true", help="Analyze only (default if --apply omitted)")
    ap.add_argument("--force", action="store_true", help="Allow --apply even if files match a previous applied hash")
    ap.add_argument("--no-age-fix", action="store_true")
    ap.add_argument("--no-overrides", action="store_true")
    args = ap.parse_args()

    with open(args.config, encoding="utf-8") as f:
        cfg = json.load(f)
    with open(os.path.join(HERE, "ovr_weights.json"), encoding="utf-8") as f:
        weights = json.load(f)
    with open(os.path.join(HERE, "ref_2020_ages.json"), encoding="utf-8") as f:
        ref_ages = json.load(f)
    overrides = {}
    if not args.no_overrides and os.path.exists(args.overrides):
        with open(args.overrides, encoding="utf-8") as f:
            overrides = json.load(f).get("players", {})

    edit_path = os.path.expanduser(args.edit or cfg["edit_path"])
    pesdb_dir = os.path.expanduser(args.pesdb or cfg["pesdb_dir"])
    pbin_path = os.path.join(pesdb_dir, "Player.bin")
    ce_path = os.path.join(pesdb_dir, "CompetitionEntry.bin")
    manifest_path = os.path.join(HERE, "applied_manifest.json")

    print(f"Mode: {'APPLY' if args.apply else 'DRY-RUN'}")
    print(f"EDIT: {edit_path}")
    print(f"PESDB: {pesdb_dir}")

    with open(edit_path, "rb") as f:
        edit_blob = f.read()
    with open(pbin_path, "rb") as f:
        pbin_cur = f.read()

    edit_sha_before = sha256_bytes(edit_blob)
    pbin_sha_before = sha256_bytes(pbin_cur)

    if args.apply and not args.force and os.path.exists(manifest_path):
        with open(manifest_path, encoding="utf-8") as f:
            manifest = json.load(f)
        prev_hashes = {
            manifest.get("edit_sha256_after"),
            manifest.get("pbin_sha256_after"),
        }
        if edit_sha_before in prev_hashes or pbin_sha_before in prev_hashes:
            raise SystemExit(
                "Aborting --apply: EDIT00000000 or Player.bin matches a previous applied hash. "
                "Restore .bak files before re-running, or pass --force to override."
            )

    parts = decrypt_pes21_bytes(edit_blob)
    buf = bytearray(parts["data"])

    with open(ce_path, "rb") as f:
        ce = zlib.decompress(f.read()[16:])
    leagues_cfg = {int(k): v for k, v in cfg["leagues"].items()}
    team_to_cid: dict[int, int] = {}
    for i in range(0, len(ce), 12):
        tid, _eid, flags = struct.unpack_from("<III", ce, i)
        cid = flags & 0xFF
        if cid in leagues_cfg:
            # Domestic leagues take precedence over continental cup cid=5 (Libertadores/SA)
            if tid not in team_to_cid or team_to_cid[tid] == 5:
                team_to_cid[tid] = cid

    # Squads in EDIT data.dat (scan beyond 700; skip obvious national teams tid < 100 or unmapped)
    pid_cid: dict[int, int] = {}
    club_pids: set[int] = set()
    max_squads = min(1500, (len(buf) - 0x9D4648) // 284)
    for s_idx in range(max_squads):
        soff = 0x9D4648 + s_idx * 284
        tid = struct.unpack_from("<I", buf, soff)[0]
        if tid == 0 or tid > 1_000_000:
            continue
        # National teams in PES 2021 have tid < 100 (mostly 1..99)
        if tid < 100 and tid not in team_to_cid:
            continue
        cid = team_to_cid.get(tid, -1)
        for p in struct.unpack_from("<40I", buf, soff)[1:]:
            if p != 0:
                club_pids.add(p)
                # Never overwrite a mapped league cid with unmapped -1 (e.g. from classic/added NT)
                if p not in pid_cid or (pid_cid[p] == -1 and cid != -1):
                    pid_cid[p] = cid

    tier_drops = cfg["tier_drops"]
    skip_gk = cfg.get("skip_goalkeepers_ovr", True)
    phys_scale = float(cfg.get("physical_drop_scale", 0.50))
    gk_soft_tiers = {k: float(v) for k, v in cfg.get("gk_soft_drop_tiers", {}).items()}
    year_delta = max(0, int(cfg.get("target_year", 2026)) - 2020)
    min_2020_age = int(cfg.get("age_fix_min_2020_age", 22))

    stats = {"tier_ovr": 0, "free_ovr": 0, "row_ovr": 0, "skills": 0, "ages": 0, "overrides": 0}
    edit_ovrs: dict[int, int] = {}
    edit_ages: dict[int, int] = {}
    before_ovrs: dict[int, list[int]] = {}
    after_ovrs: dict[int, list[int]] = {}

    for off in range(0x7C, 0x8FA000, 312):
        pid = struct.unpack_from("<I", buf, off)[0]
        if pid == 0:
            break
        raw = int.from_bytes(buf[off : off + 54], "little")
        age = (raw >> 263) & 0x3F
        pos = (raw >> 269) & 0x0F
        attrs = {k: (raw >> b) & 0x7F for k, b in BITS.items()}
        ovr0 = calc_ovr(pos, attrs, weights)
        cid = pid_cid.get(pid, -1)
        before_ovrs.setdefault(cid, []).append(ovr0)

        changed = False
        # 1. Age sanity fix (guard against young reused IDs: require age >= 22 and -1 <= diff <= 1)
        if cfg.get("fix_frozen_ages", True) and not args.no_age_fix and str(pid) in ref_ages:
            surname20, age20 = ref_ages[str(pid)]
            if age20 >= min_2020_age and age >= min_2020_age and -1 <= (age - age20) <= 1:
                ename = extract_name(buf[off : off + 312]).upper()
                if surname20 in ename:
                    age = min(55, age20 + year_delta)
                    raw = set_bits(raw, 263, 6, age)
                    changed = True
                    stats["ages"] += 1

        # 2. Tier / Outlier OVR normalization (with soft GK drop in lower tiers and scaled physical drops)
        linfo = leagues_cfg.get(cid)
        tier = linfo["tier"] if linfo else None
        if pos == 0:
            gk_scale = gk_soft_tiers.get(tier, 0.0) if skip_gk else 1.0
            if gk_scale > 0.0 and tier in tier_drops:
                rules = tier_drops[tier]
                for a in GK_ATTRS:
                    nv = drop_attr(attrs[a], age, rules, scale=gk_scale)
                    if nv != attrs[a]:
                        attrs[a] = nv
                        raw = set_bits(raw, BITS[a], 7, nv)
                        changed = True
                stats["tier_ovr"] += 1
        else:
            if tier in tier_drops:
                rules = tier_drops[tier]
                for a in ATTRS:
                    scale = phys_scale if a in PHYSICAL_ATTRS else 1.0
                    nv = drop_attr(attrs[a], age, rules, scale=scale)
                    if nv != attrs[a]:
                        attrs[a] = nv
                        raw = set_bits(raw, BITS[a], 7, nv)
                        changed = True
                stats["tier_ovr"] += 1
            elif pid not in club_pids and ovr0 >= 78:
                drop = max(3, min(14, ovr0 - 75))
                for a in OUTFIELD_ATTRS:
                    if attrs[a] > 65:
                        d_a = max(1, round(drop * phys_scale)) if a in PHYSICAL_ATTRS else drop
                        nv = max(45, attrs[a] - d_a)
                        attrs[a] = nv
                        raw = set_bits(raw, BITS[a], 7, nv)
                        changed = True
                stats["free_ovr"] += 1
            elif cid == -1 and pid in club_pids and ovr0 >= 80:
                drop = max(2, round((ovr0 - 76) * 0.55))
                for a in OUTFIELD_ATTRS:
                    if attrs[a] > 68:
                        d_a = max(1, round(drop * phys_scale)) if a in PHYSICAL_ATTRS else drop
                        nv = max(45, attrs[a] - d_a)
                        attrs[a] = nv
                        raw = set_bits(raw, BITS[a], 7, nv)
                        changed = True
                stats["row_ovr"] += 1

        # 3. Clean anomalous PlayerSkills
        if cfg.get("clean_skills", True):
            s_chg = False
            if pos == 0:
                for s in list(range(1, 28)) + list(range(33, 41)):
                    if (raw >> (390 + s - 1)) & 1:
                        raw = set_bits(raw, 390 + s - 1, 1, 0)
                        s_chg = True
            else:
                for s in GK_SKILLS:
                    if (raw >> (390 + s - 1)) & 1:
                        raw = set_bits(raw, 390 + s - 1, 1, 0)
                        s_chg = True
                if pos == 1 and attrs["Dribbling"] < 70 and attrs["Finishing"] < 65:
                    for s in TRICK_SHOOT_SKILLS:
                        if (raw >> (390 + s - 1)) & 1:
                            raw = set_bits(raw, 390 + s - 1, 1, 0)
                            s_chg = True
            if s_chg:
                changed = True
                stats["skills"] += 1

        # 4. Optional per-player overrides
        ov = overrides.get(str(pid))
        if ov:
            for a, v in ov.get("attrs", {}).items():
                attrs[a] = v
                raw = set_bits(raw, BITS[a], 7, v)
            if "skills" in ov:
                want = set(ov["skills"])
                for s_idx in range(1, 42):
                    raw = set_bits(raw, 390 + s_idx - 1, 1, 1 if s_idx in want else 0)
            raw = set_bits(raw, 376, 1, 1)
            changed = True
            stats["overrides"] += 1

        if changed:
            raw = set_bits(raw, 375, 1, 1)
            buf[off : off + 54] = raw.to_bytes(54, "little")

        ovr1 = calc_ovr(pos, attrs, weights)
        edit_ovrs[pid] = ovr1
        edit_ages[pid] = age
        after_ovrs.setdefault(cid, []).append(ovr1)

    # 5. Market Value Heuristic in Player.bin (bidirectional: floor + ceiling)
    p_raw = bytearray(zlib.decompress(pbin_cur[16:]))
    ratio = float(cfg.get("mv_apply_if_below_ratio", 0.60))
    above_ratio = float(cfg.get("mv_apply_if_above_ratio", 1.60))
    mv_updated = 0
    for off in range(8, len(p_raw), 312):
        pid = struct.unpack_from("<I", p_raw, off)[0]
        if pid not in edit_ovrs:
            continue
        old_u32 = struct.unpack_from("<I", p_raw, off + 12)[0]
        old_mv_eur = (old_u32 & 0xFFFFFF) * 100
        cid = pid_cid.get(pid, -1)
        ovr = edit_ovrs[pid]
        age = edit_ages[pid]
        linfo = leagues_cfg.get(cid)
        if linfo:
            lmult = linfo["mv_mult"]
        elif age <= 23 and ovr >= 74:
            lmult = 0.35 if pid in club_pids else 0.25
        else:
            lmult = None
        if lmult is not None:
            h_eur = heuristic_mv_eur(ovr, age, lmult)
            if old_mv_eur == 0 or old_mv_eur < ratio * h_eur or old_mv_eur > above_ratio * h_eur:
                new_units = h_eur // 100
                struct.pack_into("<I", p_raw, off + 12, (old_u32 & 0xFF000000) | (new_units & 0xFFFFFF))
                mv_updated += 1

    print(f"Summary stats: {stats}, MV updated: {mv_updated}")
    print("\nLeague OVR report (before -> after):")
    for cid, linfo in sorted(leagues_cfg.items(), key=lambda x: x[1]["name"]):
        b = before_ovrs.get(cid, [])
        a = after_ovrs.get(cid, [])
        if b:
            print(f"  {linfo['name']:<18} n={len(b):>4} | avg {statistics.mean(b):.2f} -> {statistics.mean(a):.2f} | max {max(b)} -> {max(a)}")

    if args.apply:
        ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        shutil.copy2(edit_path, f"{edit_path}.{ts}.bak")
        shutil.copy2(pbin_path, f"{pbin_path}.{ts}.bak")
        parts["data"] = bytes(buf)
        new_edit_blob = encrypt_pes21_parts(parts)
        comp_raw = zlib.compress(bytes(p_raw), level=9)
        new_pbin_blob = pbin_cur[:8] + struct.pack("<II", len(comp_raw), len(p_raw)) + comp_raw

        atomic_write_bytes(edit_path, new_edit_blob)
        atomic_write_bytes(pbin_path, new_pbin_blob)

        manifest_data = {
            "applied_at": ts,
            "edit_path": edit_path,
            "pbin_path": pbin_path,
            "edit_sha256_before": edit_sha_before,
            "edit_sha256_after": sha256_bytes(new_edit_blob),
            "pbin_sha256_before": pbin_sha_before,
            "pbin_sha256_after": sha256_bytes(new_pbin_blob),
        }
        atomic_write_bytes(manifest_path, json.dumps(manifest_data, indent=2).encode("utf-8"))
        print(f"\nApplied! Backups saved with suffix .{ts}.bak")
    else:
        print("\nDry-run complete. Use --apply to write changes.")


if __name__ == "__main__":
    main()
