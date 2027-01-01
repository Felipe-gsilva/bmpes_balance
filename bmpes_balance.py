"""Patch-agnostic Global Gaussian + MV Surrogate rebalancer for BMPES (EDIT00000000 + Player.bin)."""

import argparse
import datetime
import hashlib
import json
import math
import os
import re
import shutil
import statistics
import struct
import unicodedata
import zlib

from klashman_tactics import apply_tactics_to_edit_buffer
from pes21_crypto import decrypt_pes21_bytes, encrypt_pes21_parts
from sider_sync import atomic_write_bytes, sync_sider_ini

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
GK_SKILLS = {28, 29, 31, 33}  # GKLowPunt, GKHighPunt, GKLongThrow, GKPenaltySaver
TRICK_SHOOT_SKILLS = {1, 2, 3, 4, 5, 6, 11, 12, 13, 14, 15, 16, 17}


def set_bits(raw_int: int, bit_offset: int, width: int, value: int) -> int:
    mask = ((1 << width) - 1) << bit_offset
    return (raw_int & ~mask) | ((value & ((1 << width) - 1)) << bit_offset)


def calc_ovr(pos: int, attrs: dict[str, int], weights: dict[str, list[float]]) -> int:
    w = weights.get(str(pos), weights["5"])
    return max(40, min(99, round(sum(attrs[a] * w[i] for i, a in enumerate(ATTRS)) + w[-1])))


def effective_tier(pid: int, cid: int, leagues_cfg: dict[int, dict], club_pids: set[int]) -> str:
    if cid in leagues_cfg:
        return leagues_cfg[cid]["tier"]
    return "ROW_CLUB" if pid in club_pids else "FREE_NAT"


def apply_ovr_delta_outfield(
    attrs: dict[str, int],
    pos: int,
    delta: float,
    weights: dict[str, list[float]],
    phys_scale: float,
) -> tuple[dict[str, int], bool]:
    w = weights.get(str(pos), weights["5"])
    sensitivity = sum(w[i] * (phys_scale if a in PHYSICAL_ATTRS else 1.0) for i, a in enumerate(OUTFIELD_ATTRS))
    sensitivity = max(0.5, sensitivity)
    k = delta / sensitivity
    new_attrs = dict(attrs)
    changed = False
    for a in OUTFIELD_ATTRS:
        scale = phys_scale if a in PHYSICAL_ATTRS else 1.0
        nv = max(40, min(99, round(attrs[a] + k * scale)))
        if nv != attrs[a]:
            new_attrs[a] = nv
            changed = True
    return new_attrs, changed


def apply_ovr_delta_gk(
    attrs: dict[str, int],
    delta: float,
    weights: dict[str, list[float]],
) -> tuple[dict[str, int], bool]:
    w = weights["0"]
    sensitivity = sum(w[i] for i, a in enumerate(ATTRS) if a in GK_ATTRS)
    sensitivity = max(0.5, sensitivity)
    k = delta / sensitivity
    new_attrs = dict(attrs)
    changed = False
    for a in GK_ATTRS:
        nv = max(40, min(99, round(attrs[a] + k)))
        if nv != attrs[a]:
            new_attrs[a] = nv
            changed = True
    return new_attrs, changed


def extract_name(chunk: bytes) -> str:
    """Extract UTF-8 player name from fixed offset +54 of the 312-byte EDIT player record."""
    return chunk[54:115].split(b"\x00", 1)[0].decode("utf-8", "ignore").strip()


def normalize_tokens(s: str) -> list[str]:
    s = unicodedata.normalize("NFKD", s)
    s = "".join(ch for ch in s if not unicodedata.combining(ch))
    s = s.upper().replace(".", " ").replace("-", " ").replace("'", " ")
    return re.findall(r"[A-Z]+", s)


def names_match(first20: str, last20: str, edit_name: str) -> bool:
    """Require surname match AND first-name / initial match to avoid false age updates."""
    etoks = normalize_tokens(edit_name)
    if not etoks or etoks[-1] != last20:
        return False
    if first20 == "":
        return len(etoks) == 1 and etoks[0] == last20
    if len(etoks) < 2:
        return False
    if len(first20) == 1:
        return any(t.startswith(first20) for t in etoks[:-1])
    return (first20 in etoks[:-1]) or (len(etoks[0]) == 1 and first20.startswith(etoks[0]))


def pos_grp(pos: int) -> int:
    if pos == 0:
        return 0
    if pos <= 3:
        return 1
    if pos <= 8:
        return 2
    return 3


def mv_features(ovr: int, age: int, pg: int, cid: int, learned_cids: list[int]) -> list[float]:
    ovr_c = max(55.0, min(95.0, float(ovr)))
    age_c = max(16.0, min(40.0, float(age)))
    o = (ovr_c - 75.0) / 10.0
    o_75 = max(0.0, ovr_c - 75.0) / 10.0
    o_80 = max(0.0, ovr_c - 80.0) / 10.0
    o_85 = max(0.0, ovr_c - 85.0) / 10.0
    a = (age_c - 25.0) / 5.0
    a_yng = max(0.0, 23.0 - age_c) / 5.0
    a_old = max(0.0, age_c - 28.0) / 5.0
    a_vet = max(0.0, age_c - 32.0) / 5.0
    x = [1.0, o, o_75, o_80, o_85, a, a_yng, a_old, a_vet, o_75 * a_yng, o_75 * a_old]
    x += [1.0 if pg == 0 else 0.0, 1.0 if pg == 2 else 0.0, 1.0 if pg == 3 else 0.0]
    for c in learned_cids:
        if c != 9:
            x.append(1.0 if cid == c else 0.0)
    return x


def _solve_weighted_ridge(X: list[list[float]], y: list[float], sample_w: list[float], ridge: float = 1e-2) -> list[float]:
    m = len(X[0])
    ATA = [[0.0] * m for _ in range(m)]
    ATb = [0.0] * m
    for row, target, ws in zip(X, y, sample_w):
        for i in range(m):
            xi = row[i] * ws
            ATb[i] += xi * target
            for j in range(m):
                ATA[i][j] += xi * row[j]
    for i in range(m):
        ATA[i][i] += ridge
    aug = [ATA[i] + [ATb[i]] for i in range(m)]
    for col in range(m):
        piv = max(range(col, m), key=lambda r: abs(aug[r][col]))
        aug[col], aug[piv] = aug[piv], aug[col]
        div = aug[col][col] or 1e-9
        for j in range(col, m + 1):
            aug[col][j] /= div
        for r in range(m):
            if r != col and aug[r][col] != 0.0:
                f = aug[r][col]
                for j in range(col, m + 1):
                    aug[r][j] -= f * aug[col][j]
    return [aug[i][m] for i in range(m)]


def fit_mv_surrogate(
    p_raw: bytearray,
    edit_ovrs: dict[int, int],
    edit_ages: dict[int, int],
    edit_pos: dict[int, int],
    pid_cid: dict[int, int],
    leagues_cfg: dict[int, dict],
    min_train_per_league: int = 25,
) -> tuple[list[int], list[float], dict]:
    raw_samples = []
    cid_counts: dict[int, int] = {}
    top5_cids = {9, 10, 11, 12, 39}

    for off in range(8, len(p_raw), 312):
        pid = struct.unpack_from("<I", p_raw, off)[0]
        if pid not in edit_ovrs:
            continue
        cid = pid_cid.get(pid, -1)
        if cid not in leagues_cfg:
            continue
        mv_eur = (struct.unpack_from("<I", p_raw, off + 12)[0] & 0xFFFFFF) * 100
        ovr = edit_ovrs[pid]
        age = edit_ages[pid]
        pos = edit_pos[pid]
        if ovr < 58 or not (16 <= age <= 40) or mv_eur < 200_000:
            continue
        if cid in top5_cids and ((ovr >= 78 and mv_eur < 4_000_000) or (ovr >= 83 and mv_eur < 12_000_000)):
            continue
        raw_samples.append((ovr, age, pos_grp(pos), cid, math.log(mv_eur)))
        cid_counts[cid] = cid_counts.get(cid, 0) + 1

    learned_cids = sorted({9} | {c for c, cnt in cid_counts.items() if cnt >= min_train_per_league})
    train_samples = [s for s in raw_samples if s[3] in learned_cids]
    X = [mv_features(ovr, age, pg, cid, learned_cids) for ovr, age, pg, cid, _ in train_samples]
    y = [log_mv for *_, log_mv in train_samples]

    sample_w = [1.0] * len(X)
    beta = [0.0] * len(X[0])
    delta = 0.55
    for _ in range(8):
        beta = _solve_weighted_ridge(X, y, sample_w, ridge=1e-2)
        for idx, (row, target) in enumerate(zip(X, y)):
            res = target - sum(a * b for a, b in zip(row, beta))
            sample_w[idx] = 1.0 if abs(res) <= delta else delta / abs(res)

    preds = [sum(a * b for a, b in zip(row, beta)) for row in X]
    y_mean = statistics.mean(y)
    r2 = 1.0 - sum((yi - pi) ** 2 for yi, pi in zip(y, preds)) / max(1e-9, sum((yi - y_mean) ** 2 for yi in y))
    med_rel_err = statistics.median(abs(math.exp(pi - yi) - 1.0) for yi, pi in zip(y, preds))
    diag = {
        "n_train": len(X),
        "r2_log": r2,
        "median_rel_err": med_rel_err,
        "pos_mults": {k: round(math.exp(beta[idx]), 2) for k, idx in [("GK", 11), ("MID", 12), ("FWD", 13)]},
        "league_mults": {
            leagues_cfg[c]["name"]: round(math.exp(beta[14 + i]), 2)
            for i, c in enumerate([x for x in learned_cids if x != 9])
        },
    }
    return learned_cids, beta, diag


def round_50k_clamp(eur: float, min_eur: int = 50_000, max_eur: int = 220_000_000) -> int:
    rounded = int(round(eur / 50_000.0) * 50_000)
    return max(min_eur, min(max_eur, rounded))


def predict_mv_surrogate(
    ovr: int,
    age: int,
    pos: int,
    cid: int,
    league_mult: float,
    learned_cids: list[int],
    beta: list[float],
) -> int:
    pg = pos_grp(pos)
    base_pl = math.exp(sum(a * b for a, b in zip(mv_features(ovr, age, pg, 9, learned_cids), beta)))
    if cid == 9:
        pred_eur = base_pl
    elif cid in learned_cids:
        non_pl = [c for c in learned_cids if c != 9]
        idx = non_pl.index(cid)
        learned_mult = math.exp(beta[14 + idx])
        eff_mult = max(learned_mult, league_mult / 1.25)
        pred_eur = base_pl * eff_mult
    else:
        pred_eur = base_pl * (league_mult / 1.25)
    return round_50k_clamp(pred_eur)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def build_league_mappings(cfg: dict, ce: bytes, buf: bytearray) -> tuple[dict[int, dict], dict[int, int], set[int]]:
    leagues_cfg = {int(k): v for k, v in cfg["leagues"].items()}
    cid_rank = {int(cid): idx for idx, cid in enumerate(cfg["leagues"].keys())}

    team_to_cid: dict[int, int] = {}
    for i in range(0, len(ce), 12):
        tid, _eid, flags = struct.unpack_from("<III", ce, i)
        if tid < 100:
            continue
        cid = flags & 0xFF
        if cid in leagues_cfg:
            if tid not in team_to_cid or cid_rank[cid] < cid_rank[team_to_cid[tid]]:
                team_to_cid[tid] = cid

    pid_cid: dict[int, int] = {}
    club_pids: set[int] = set()
    max_squads = min(1500, (len(buf) - 0x9D4648) // 284)
    for s_idx in range(max_squads):
        soff = 0x9D4648 + s_idx * 284
        tid = struct.unpack_from("<I", buf, soff)[0]
        if tid == 0 or tid > 1_000_000:
            continue
        if tid < 100 and tid not in team_to_cid:
            continue
        cid = team_to_cid.get(tid, -1)
        for p in struct.unpack_from("<40I", buf, soff)[1:]:
            if p == 0:
                continue
            club_pids.add(p)
            if p not in pid_cid:
                pid_cid[p] = cid
            elif pid_cid[p] == -1 and cid != -1:
                pid_cid[p] = cid
            elif cid in cid_rank and pid_cid[p] in cid_rank and cid_rank[cid] < cid_rank[pid_cid[p]]:
                pid_cid[p] = cid

    return leagues_cfg, pid_cid, club_pids


def group_label(pid: int, cid: int, leagues_cfg: dict[int, dict], club_pids: set[int]) -> str:
    if cid in leagues_cfg:
        return leagues_cfg[cid]["name"]
    return "Other Clubs (RoW)" if pid in club_pids else "Free / National-only"


def main() -> None:
    ap = argparse.ArgumentParser(description="BMPES patch-agnostic Global Gaussian + MV Surrogate rebalancer")
    ap.add_argument("--config", default=os.path.join(HERE, "config.json"))
    ap.add_argument("--overrides", default=os.path.join(HERE, "overrides.json"))
    ap.add_argument("--edit", help="Override EDIT00000000 path")
    ap.add_argument("--pesdb", help="Override pesdb directory")
    ap.add_argument("--apply", action="store_true", help="Write changes (creates .bak backups)")
    ap.add_argument("--dry-run", action="store_true", help="Analyze only (default if --apply omitted)")
    ap.add_argument("--force", action="store_true", help="Allow --apply even if files match a previous applied hash")
    ap.add_argument("--no-age-fix", action="store_true")
    ap.add_argument("--no-overrides", action="store_true")
    ap.add_argument("--tactics-dir", help="Override folder containing Klashman *.PES2021_tactics files")
    ap.add_argument("--no-tactics", action="store_true", help="Skip Klashman tactical preset injection")
    ap.add_argument("--game-dir", help="Override PES 2021 installation folder containing sider.ini")
    ap.add_argument("--no-sider-sync", action="store_true", help="Skip sider.ini and PES21_Hook EDIT sync")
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
    game_dir = os.path.expanduser(args.game_dir or cfg.get("game_dir", ""))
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

    leagues_cfg, pid_cid, club_pids = build_league_mappings(cfg, ce, buf)

    # Pass 1: Empirical Gaussian stats (mean, stdev) per tier on non-GK active players (ovr > 45)
    tier_ovrs: dict[str, list[int]] = {}
    for off in range(0x7C, 0x8FA000, 312):
        pid = struct.unpack_from("<I", buf, off)[0]
        if pid == 0:
            break
        raw = int.from_bytes(buf[off : off + 54], "little")
        pos = (raw >> 269) & 0x0F
        if pos == 0:
            continue
        attrs = {k: (raw >> b) & 0x7F for k, b in BITS.items()}
        ovr0 = calc_ovr(pos, attrs, weights)
        if ovr0 <= 45:
            continue
        cid = pid_cid.get(pid, -1)
        tier = effective_tier(pid, cid, leagues_cfg, club_pids)
        tier_ovrs.setdefault(tier, []).append(ovr0)

    tier_stats: dict[str, tuple[float, float]] = {}
    for t, vals in tier_ovrs.items():
        if len(vals) >= 2:
            tier_stats[t] = (statistics.mean(vals), max(1.0, statistics.stdev(vals)))

    gaussian_targets = {k: (float(v[0]), float(v[1])) for k, v in cfg.get("gaussian_targets", {}).items()}
    tier_max_ovr = {k: int(v) for k, v in cfg.get("tier_max_ovr", {}).items()}
    skip_gk = cfg.get("skip_goalkeepers_ovr", True)
    phys_scale = float(cfg.get("physical_drop_scale", 0.50))
    youth_relief_age = int(cfg.get("youth_relief_age", 20))
    youth_relief_ovr = float(cfg.get("youth_relief_ovr", 0.75))
    gk_soft_tiers = {k: float(v) for k, v in cfg.get("gk_soft_drop_tiers", {}).items()}
    year_delta = max(0, int(cfg.get("target_year", 2026)) - 2020)
    min_2020_age = int(cfg.get("age_fix_min_2020_age", 22))

    stats = {
        "tier_ovr": 0, "free_ovr": 0, "row_ovr": 0, "gk_soft": 0,
        "skills": 0, "ages": 0, "overrides": 0,
        "mv_zero_filled": 0, "mv_floor_lifted": 0, "mv_ceiling_capped": 0,
    }
    edit_ovrs_before: dict[int, int] = {}
    edit_ovrs: dict[int, int] = {}
    edit_ages: dict[int, int] = {}
    edit_pos: dict[int, int] = {}
    before_groups: dict[str, list[int]] = {}
    after_groups: dict[str, list[int]] = {}

    ordered_labels: list[str] = []
    for entry in leagues_cfg.values():
        if entry["name"] not in ordered_labels:
            ordered_labels.append(entry["name"])
    ordered_labels.extend(["Other Clubs (RoW)", "Free / National-only"])

    # Pass 2: Age fix, Global Gaussian normalization, Skill cleanup, Overrides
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
        tier = effective_tier(pid, cid, leagues_cfg, club_pids)
        g_lbl = group_label(pid, cid, leagues_cfg, club_pids)
        if ovr0 > 45:
            before_groups.setdefault(g_lbl, []).append(ovr0)

        changed = False

        # 1. Strict name + surname age sanity fix
        if cfg.get("fix_frozen_ages", True) and not args.no_age_fix and str(pid) in ref_ages:
            first20, last20, age20 = ref_ages[str(pid)]
            if age20 >= min_2020_age and age >= min_2020_age and -1 <= (age - age20) <= 1:
                ename = extract_name(buf[off : off + 312])
                if names_match(first20, last20, ename):
                    age = min(55, age20 + year_delta)
                    raw = set_bits(raw, 263, 6, age)
                    changed = True
                    stats["ages"] += 1

        # 2. Global Gaussian OVR normalization + optional tier_max_ovr cap
        if ovr0 > 45 and tier in gaussian_targets and tier in tier_stats:
            mu_cur, sd_cur = tier_stats[tier]
            mu_t, sd_t = gaussian_targets[tier]
            if pos == 0:
                gk_scale = gk_soft_tiers.get(tier, 0.0) if skip_gk else 1.0
                delta_gk = gk_scale * min(0.0, mu_t - mu_cur) if gk_scale > 0.0 else 0.0
                if tier in tier_max_ovr and (ovr0 + delta_gk) > tier_max_ovr[tier]:
                    delta_gk = float(tier_max_ovr[tier] - ovr0)
                if delta_gk < -0.45:
                    new_attrs, chg = apply_ovr_delta_gk(attrs, delta_gk, weights)
                    if chg:
                        attrs = new_attrs
                        for a in GK_ATTRS:
                            raw = set_bits(raw, BITS[a], 7, attrs[a])
                        changed = True
                        stats["gk_soft"] += 1
            else:
                z = (ovr0 - mu_cur) / sd_cur
                target = max(45.0, min(float(ovr0), mu_t + z * sd_t))
                if tier in tier_max_ovr:
                    target = min(target, float(tier_max_ovr[tier]))
                delta = target - ovr0
                if age <= youth_relief_age and delta < -1.0:
                    delta = min(0.0, delta + youth_relief_ovr)
                    if tier in tier_max_ovr:
                        delta = min(delta, float(tier_max_ovr[tier] - ovr0))
                if delta < -0.45:
                    new_attrs, chg = apply_ovr_delta_outfield(attrs, pos, delta, weights, phys_scale)
                    if chg:
                        attrs = new_attrs
                        for a in OUTFIELD_ATTRS:
                            raw = set_bits(raw, BITS[a], 7, attrs[a])
                        changed = True
                        if tier == "ROW_CLUB":
                            stats["row_ovr"] += 1
                        elif tier == "FREE_NAT":
                            stats["free_ovr"] += 1
                        else:
                            stats["tier_ovr"] += 1

        # 3. Clean anomalous PlayerSkills
        if cfg.get("clean_skills", True):
            s_chg = False
            if pos == 0:
                for s in list(range(1, 28)) + [30, 32, 34, 35, 36, 37, 38, 40]:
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
                raw = set_bits(raw, 376, 1, 1)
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
        edit_ovrs_before[pid] = ovr0
        edit_ovrs[pid] = ovr1
        edit_ages[pid] = age
        edit_pos[pid] = pos
        if ovr0 > 45:
            after_groups.setdefault(g_lbl, []).append(ovr1)

    tactics_report = None
    tactics_dir_raw = args.tactics_dir or cfg.get("tactics_dir", "")
    tactics_dir = os.path.expanduser(tactics_dir_raw) if tactics_dir_raw else ""
    if cfg.get("tactics_enabled", False) and not args.no_tactics and tactics_dir and os.path.isdir(tactics_dir):
        tactics_report = apply_tactics_to_edit_buffer(
            buf,
            tactics_dir,
            ce_bytes=ce,
            leagues_cfg=leagues_cfg,
            archetype_map=cfg.get("tactics_archetypes"),
        )

    # 5. Self-sufficient Huber Log-Linear Market Value Surrogate on Player.bin
    p_raw = bytearray(zlib.decompress(pbin_cur[16:]))
    if cfg.get("mv_surrogate_enabled", True):
        min_train = int(cfg.get("mv_min_train_per_league", 25))
        learned_cids, beta, mv_diag = fit_mv_surrogate(
            p_raw, edit_ovrs, edit_ages, edit_pos, pid_cid, leagues_cfg, min_train_per_league=min_train
        )
        floor_ratio = float(cfg.get("mv_floor_ratio", 0.20))
        floor_max_existing = int(cfg.get("mv_floor_max_existing_eur", 5_000_000))
        ceiling_ratio = float(cfg.get("mv_ceiling_ratio", 3.50))
        ceiling_cap_mult = float(cfg.get("mv_ceiling_cap_mult", 2.20))
        min_ovr_drop = int(cfg.get("mv_ceiling_min_ovr_drop", 3))

        for off in range(8, len(p_raw), 312):
            pid = struct.unpack_from("<I", p_raw, off)[0]
            if pid not in edit_ovrs:
                continue
            ovr = edit_ovrs[pid]
            if ovr <= 45:
                continue
            old_u32 = struct.unpack_from("<I", p_raw, off + 12)[0]
            old_mv_eur = (old_u32 & 0xFFFFFF) * 100
            cid = pid_cid.get(pid, -1)
            age = edit_ages[pid]
            pos = edit_pos[pid]
            linfo = leagues_cfg.get(cid)
            if not linfo and not (age <= 23 and ovr >= 74):
                continue

            lmult = linfo["mv_mult"] if linfo else (0.35 if pid in club_pids else 0.25)
            tier = linfo["tier"] if linfo else ("ROW_CLUB" if pid in club_pids else "FREE_NAT")
            pred_eur = predict_mv_surrogate(ovr, age, pos, cid, lmult, learned_cids, beta)

            new_eur = None
            if old_mv_eur == 0:
                new_eur = pred_eur
                stats["mv_zero_filled"] += 1
            elif old_mv_eur < floor_ratio * pred_eur and old_mv_eur < floor_max_existing:
                new_eur = pred_eur
                stats["mv_floor_lifted"] += 1
            elif (
                tier != "EURO_TOP5"
                and (edit_ovrs_before[pid] - ovr) >= min_ovr_drop
                and old_mv_eur > ceiling_ratio * pred_eur
            ):
                new_eur = round_50k_clamp(min(float(old_mv_eur), ceiling_cap_mult * pred_eur))
                stats["mv_ceiling_capped"] += 1

            if new_eur is not None:
                new_units = new_eur // 100
                struct.pack_into("<I", p_raw, off + 12, (old_u32 & 0xFF000000) | (new_units & 0xFFFFFF))

        print(
            f"MV Surrogate: n_train={mv_diag['n_train']}, R2(logMV)={mv_diag['r2_log']:.4f}, "
            f"median_rel_err={mv_diag['median_rel_err']*100:.1f}%"
        )
        print(f"  pos_mults={mv_diag['pos_mults']}")
        print(f"  league_mults(vs PL=1.00)={mv_diag['league_mults']}")
    else:
        print("MV Surrogate: disabled")
    sider_report = None
    if (
        not args.no_sider_sync
        and cfg.get("sider_sync_enabled", True)
        and game_dir
        and os.path.isfile(os.path.join(game_dir, "sider.ini"))
    ):
        sider_report = sync_sider_ini(game_dir, cfg.get("sider_mods", {}), apply=bool(args.apply))

    if tactics_report is not None:
        print(
            f"Klashman Tactics: matched={tactics_report['matched_total']} "
            f"(exact={tactics_report['exact_count']}, remapped={tactics_report['remap_count']}, "
            f"archetypes={tactics_report.get('archetype_count', 0)}, "
            f"xi_reordered={tactics_report['xi_reordered']}, "
            f"adv_remapped={tactics_report['adv_remapped']}, adv_cleared={tactics_report['adv_cleared']})"
        )
    if sider_report is not None:
        print(
            f"Sider sync: changed={sider_report['changed']}, "
            f"added_cpk={sider_report['added_cpk']}, disabled_cpk={sider_report['disabled_cpk']}, "
            f"added_lua={sider_report['added_lua']}, disabled_lua={sider_report['disabled_lua']}, "
            f"already_present={sider_report['already_present']}, "
            f"missing_on_disk={sider_report['missing_on_disk']}"
        )
    print(f"Summary stats: {stats}")
    print("\nLeague OVR report (before -> after, ovr0 > 45):")
    for g_lbl in ordered_labels:
        b = before_groups.get(g_lbl, [])
        a = after_groups.get(g_lbl, [])
        if not b:
            continue
        b_sd = statistics.stdev(b) if len(b) > 1 else 0.0
        a_sd = statistics.stdev(a) if len(a) > 1 else 0.0
        print(
            f"  {g_lbl:<22} n={len(b):>4} | "
            f"{statistics.mean(b):>5.2f}±{b_sd:>4.2f} (max {max(b):>2}) -> "
            f"{statistics.mean(a):>5.2f}±{a_sd:>4.2f} (max {max(a):>2})"
        )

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

        pes21_hook_synced = False
        pes21_hook_dir = os.path.join(game_dir, "PES21_Hook") if game_dir else ""
        if (
            not args.no_sider_sync
            and cfg.get("sync_pes21_hook_edit", True)
            and pes21_hook_dir
            and os.path.isdir(pes21_hook_dir)
        ):
            hook_edit_path = os.path.join(pes21_hook_dir, os.path.basename(edit_path))
            new_edit_sha = sha256_bytes(new_edit_blob)
            hook_sha = None
            if os.path.isfile(hook_edit_path):
                with open(hook_edit_path, "rb") as f:
                    hook_sha = sha256_bytes(f.read())
            if hook_sha != new_edit_sha:
                if os.path.isfile(hook_edit_path):
                    shutil.copy2(hook_edit_path, f"{hook_edit_path}.{ts}.bak")
                atomic_write_bytes(hook_edit_path, new_edit_blob)
                pes21_hook_synced = True
                print(f"Synced {os.path.basename(edit_path)} -> {hook_edit_path}")

        manifest_data = {
            "applied_at": ts,
            "edit_path": edit_path,
            "pbin_path": pbin_path,
            "edit_sha256_before": edit_sha_before,
            "edit_sha256_after": sha256_bytes(new_edit_blob),
            "pbin_sha256_before": pbin_sha_before,
            "pbin_sha256_after": sha256_bytes(new_pbin_blob),
        }
        if tactics_report is not None:
            manifest_data["tactics_matched"] = tactics_report["matched_total"]
        if sider_report is not None:
            manifest_data["sider_sync"] = {
                "changed": sider_report["changed"],
                "added_cpk": sider_report["added_cpk"],
                "disabled_cpk": sider_report["disabled_cpk"],
                "added_lua": sider_report["added_lua"],
                "disabled_lua": sider_report["disabled_lua"],
                "missing_on_disk": sider_report["missing_on_disk"],
            }
        manifest_data["pes21_hook_synced"] = pes21_hook_synced
        atomic_write_bytes(manifest_path, json.dumps(manifest_data, indent=2).encode("utf-8"))
        print(f"\nApplied! Backups saved with suffix .{ts}.bak")
    else:
        print("\nDry-run complete. Use --apply to write changes.")


if __name__ == "__main__":
    main()
