"""Safe Klashman 26/27 tactical preset injector for BMPES EDIT00000000."""

import argparse
import datetime
import glob
import json
import os
import re
import shutil
import struct
import unicodedata
import zlib

from pes21_crypto import decrypt_pes21_bytes, encrypt_pes21_parts

HERE = os.path.dirname(os.path.abspath(__file__))

SQUADS_TABLE_OFFSET = 0x9D4648
SENTINEL_TID = 262143

POS_NAMES = {
    0: "GK", 1: "CB", 2: "LB", 3: "RB", 4: "DMF", 5: "CMF",
    6: "LMF", 7: "RMF", 8: "AMF", 9: "LWF", 10: "RWF", 11: "SS", 12: "CF",
}

# Symmetric lower-triangle positional affinity costs for 0..12
# Rows correspond to pos 0..12: GK, CB, LB, RB, DMF, CMF, LMF, RMF, AMF, LWF, RWF, SS, CF
_POS_LOWER = [
    [0.0],  # 0 GK
    [100.0, 0.0],  # 1 CB
    [100.0, 2.5, 0.0],  # 2 LB
    [100.0, 2.5, 4.5, 0.0],  # 3 RB
    [100.0, 2.0, 3.5, 3.5, 0.0],  # 4 DMF
    [100.0, 4.5, 4.0, 4.0, 1.5, 0.0],  # 5 CMF
    [100.0, 6.0, 1.5, 5.0, 3.5, 2.5, 0.0],  # 6 LMF
    [100.0, 6.0, 5.0, 1.5, 3.5, 2.5, 3.5, 0.0],  # 7 RMF
    [100.0, 7.5, 5.5, 5.5, 3.5, 1.5, 2.5, 2.5, 0.0],  # 8 AMF
    [100.0, 9.5, 3.0, 6.5, 6.0, 3.5, 1.5, 4.5, 2.0, 0.0],  # 9 LWF
    [100.0, 9.5, 6.5, 3.0, 6.0, 3.5, 4.5, 1.5, 2.0, 3.0, 0.0],  # 10 RWF
    [100.0, 10.5, 7.5, 7.5, 6.5, 3.5, 4.0, 4.0, 1.5, 2.0, 2.0, 0.0],  # 11 SS
    [100.0, 12.0, 9.0, 9.0, 8.0, 5.0, 5.0, 5.0, 3.0, 3.0, 3.0, 1.2, 0.0],  # 12 CF
]


def _build_pos_dist() -> list[list[float]]:
    mat = [[0.0] * 13 for _ in range(13)]
    for i, row in enumerate(_POS_LOWER):
        for j, val in enumerate(row):
            mat[i][j] = val
            mat[j][i] = val
    return mat


POS_DIST = _build_pos_dist()

# Characters NFKD does not decompose into ASCII base letters
_CHAR_MAP = str.maketrans({
    "Ø": "O", "ø": "o",
    "Æ": "AE", "æ": "ae",
    "Œ": "OE", "œ": "oe",
    "Ł": "L", "ł": "l",
    "ß": "SS",
    "Đ": "D", "đ": "d",
})

_STOP_TOKENS = {
    "FC", "CF", "SC", "AC", "AS", "SS", "SSC", "US", "UD", "CD", "CA",
    "RC", "RCD", "SD", "FK", "SK", "SV", "TSV", "VFB", "VFL", "FSV", "BSC",
    "AFC", "RFC", "CLUB", "CLUBE", "DE", "FUTBOL", "CALCIO", "CP", "SL",
    "KV", "KRC", "KAA", "RSC", "VV", "BC", "BK", "IF", "FF", "IK", "GD",
    "EC", "SE", "CR", "AD", "REAL", "USL", "FODBOLD",
    "1846", "1899", "1907", "1919", "04",
}

# Verified EN->PT national team aliases + verified European club aliases
ALIASES = {
    "IRELAND": "IRLANDA",
    "NORTHERN IRELAND": "IRLANDA DO NORTE",
    "SCOTLAND": "ESCOCIA",
    "WALES": "PAIS GALES",
    "ENGLAND": "INGLATERRA",
    "SPAIN": "ESPANHA",
    "FRANCE": "FRANCA",
    "BELGIUM": "BELGICA",
    "NETHERLANDS": "HOLANDA",
    "SWITZERLAND": "SUICA",
    "ITALY": "ITALIA",
    "CZECH REPUBLIC": "REPUBLICA TCHECA",
    "GERMANY": "ALEMANHA",
    "DENMARK": "DINAMARCA",
    "NORWAY": "NORUEGA",
    "SWEDEN": "SUECIA",
    "POLAND": "POLONIA",
    "SLOVAKIA": "ESLOVAQUIA",
    "HUNGARY": "HUNGRIA",
    "CROATIA": "CROACIA",
    "ROMANIA": "ROMENIA",
    "GREECE": "GRECIA",
    "TURKEY": "TURQUIA",
    "UKRAINE": "UCRANIA",
    "MOROCCO": "MARROCOS",
    "EGYPT": "EGITO",
    "CAMEROON": "CAMAROES",
    "SOUTH AFRICA": "AFRICA DO SUL",
    "UNITED STATES": "ESTADOS UNIDOS",
    "BRAZIL": "BRASIL",
    "PARAGUAY": "PARAGUAI",
    "URUGUAY": "URUGUAI",
    "ECUADOR": "EQUADOR",
    "JAPAN": "JAPAO",
    "SOUTH KOREA": "COREIA DO SUL",
    "NORTH KOREA": "COREIA DO NORTE",
    "SAUDI ARABIA": "ARABIA SAUDITA",
    "LATVIA": "LETONIA",
    "LEBANON": "LIBANO",
    "QATAR": "CATAR",
    "THAILAND": "TAILANDIA",
    "UNITED ARAB EMIRATES": "EMIRADOS ARABES UNIDOS",
    "ALGERIA": "ARGELIA",
    "BURKINA FASO": "BURKINA FASSO",
    "COTE D IVOIRE": "COSTA DO MARFIM",
    "GHANA": "GANA",
    "NEW ZEALAND": "NOVA ZELANDIA",
    "AZERBAIJAN": "AZERBAIJAO",
    "BELARUS": "BIELORRUSSIA",
    "BOSNIA AND HERZEGOVINA": "BOSNIA HERZEGOVINA",
    "CYPRUS": "CHIPRE",
    "ICELAND": "ISLANDIA",
    "KAZAKHSTAN": "CAZAQUISTAO",
    "LUXEMBOURG": "LUXEMBURGO",
    "NORTH MACEDONIA": "MACEDONIA DO NORTE",
    "UZBEKISTAN": "UZBEQUISTAO",
    "SERBIA": "SERVIA",
    "CONGO DR": "DR CONGO",
    "IRAQ": "IRAQUE",
    "JORDAN": "JORDANIA",
    "OMAN": "OMA",
    "GUINEA": "GUINE",
    "FINLAND": "FINLANDIA",
    "SLOVENIA": "ESLOVENIA",
    "IRAN": "IRA",
    "INTER MILAN": "INTERNAZIONALE",
    "BAYER LEVERKUSEN": "BAYER LEVERKUSEN",
    "SPARTA PRAGUE": "SPARTA PRAHA",
    "SLAVIA PRAGUE": "SLAVIA PRAHA",
    "STADE RENNAIS": "RENNES",
    "STADE BRESTOIS": "BREST",
    "KBENHAVN": "KOBENHAVN",
    "NORDSJLLAND": "NORDSJAELLAND",
    "VITORIA SPORT": "VITORIA GUIMARAES",
    "AARHUS GF": "AGF AARHUS",
    "SNDERJYSKE": "SONDERJYSKE",
    "BORUSSIA MONCHENGLADBACH": "MONCHENGLADBACH",
    "EINTRACHT FRANKFURT": "EINTRACH FRANKFURT",
    "UNION BERLIN": "UNION BERLINER",
    "TSG HOFFENHEIM": "HOFFENHEIM",
    "COMO": "COMO",
    "EXCELSIOR ROTTERDAM": "EXCELSIOR",
    "SOCHAUX MONTBELIARD": "SOCHAUX",
    "ZULTE WAREGEM": "ZULTE WAREGEN",
    "CLERMONT FOOT": "CLERMONT",
    "DUNKERQUE": "DUNKERQUE",
    "SPORTING": "SPORTING CP",
}


def norm_team_name(name: str) -> str:
    """Normalize a team name to uppercase alphanumeric tokens without prefixes/suffixes."""
    s = name.translate(_CHAR_MAP)
    s = unicodedata.normalize("NFKD", s)
    s = "".join(c for c in s if not unicodedata.combining(c))
    s = re.sub(r"[^A-Z0-9 ]", " ", s.upper())
    all_toks = s.split()
    filtered = [t for t in all_toks if t not in _STOP_TOKENS]
    return " ".join(filtered if filtered else all_toks)


def _norm_alnum(name: str) -> str:
    s = name.translate(_CHAR_MAP)
    s = unicodedata.normalize("NFKD", s)
    s = "".join(c for c in s if not unicodedata.combining(c))
    return re.sub(r"[^A-Z0-9]", "", s.upper())


def parse_teams(buf: bytes | bytearray) -> dict[int, str]:
    """Dynamically locate and parse the 588-byte team table in decrypted EDIT data."""
    anchor = -1
    for needle, expected_tid in (
        (b"MANCHESTER UNITED\x00", 100),
        (b"ARSENAL\x00", 101),
        (b"REAL MADRID\x00", 109),
    ):
        pos = 0
        while True:
            idx = buf.find(needle, pos)
            if idx == -1:
                break
            rec = idx - 104
            if rec >= 0 and struct.unpack_from("<I", buf, rec)[0] == expected_tid:
                anchor = rec
                break
            pos = idx + 1
        if anchor != -1:
            break
    if anchor == -1:
        raise RuntimeError("Could not locate 588-byte team table inside EDIT buffer")

    start = anchor
    while start >= 588:
        cand = struct.unpack_from("<I", buf, start - 588)[0]
        if cand == 0 or cand >= SENTINEL_TID:
            break
        start -= 588

    teams: dict[int, str] = {}
    off = start
    while off + 588 <= len(buf):
        tid = struct.unpack_from("<I", buf, off)[0]
        if tid == 0 or tid >= SENTINEL_TID:
            break
        name = buf[off + 104 : off + 174].split(b"\x00", 1)[0].decode("utf-8", "ignore").strip()
        teams[tid] = name
        off += 588
    return teams


def _is_valid_tact_record(buf: bytes | bytearray, off: int) -> bool:
    if off < 0 or off + 628 > len(buf):
        return False
    tid = struct.unpack_from("<I", buf, off)[0]
    if tid == 0 or tid >= SENTINEL_TID:
        return False
    return buf[off + 4] == 0 and buf[off + 15] == 3 and buf[off + 16] == 52


def parse_tactics(buf: bytes | bytearray) -> dict[int, int]:
    """Dynamically locate and parse the 628-byte tactics table (`tid -> byte offset`)."""
    anchor = -1
    pos = SQUADS_TABLE_OFFSET
    needle = b"\x64\x00\x00\x00\x00"  # tid=100 followed by GK slot pos=0
    while True:
        idx = buf.find(needle, pos)
        if idx == -1:
            break
        if (
            idx + 628 + 17 <= len(buf)
            and buf[idx + 15] == 3
            and buf[idx + 16] == 52
            and struct.unpack_from("<I", buf, idx + 628)[0] == 101
            and _is_valid_tact_record(buf, idx + 628)
        ):
            anchor = idx
            break
        pos = idx + 1
    if anchor == -1:
        raise RuntimeError("Could not locate 628-byte tactics table inside EDIT buffer")

    start = anchor
    while start - 628 >= SQUADS_TABLE_OFFSET and _is_valid_tact_record(buf, start - 628):
        start -= 628

    tactics: dict[int, int] = {}
    off = start
    while _is_valid_tact_record(buf, off):
        tid = struct.unpack_from("<I", buf, off)[0]
        tactics[tid] = off
        off += 628
    return tactics


def parse_squads(buf: bytes | bytearray) -> dict[int, tuple[int, ...]]:
    """Parse 284-byte squad records starting at 0x9D4648 (`tid -> 40 pids`)."""
    squads: dict[int, tuple[int, ...]] = {}
    max_squads = min(1500, (len(buf) - SQUADS_TABLE_OFFSET) // 284)
    for s_idx in range(max_squads):
        soff = SQUADS_TABLE_OFFSET + s_idx * 284
        tid = struct.unpack_from("<I", buf, soff)[0]
        if tid == 0 or tid >= SENTINEL_TID:
            break
        squads[tid] = struct.unpack_from("<40I", buf, soff + 4)
    return squads


def parse_player_positions(buf: bytes | bytearray) -> dict[int, tuple[int, str]]:
    """Parse player primary position and name (`pid -> (pos, name)`) from EDIT players."""
    players: dict[int, tuple[int, str]] = {}
    end = min(0x8FA000, len(buf) - 312)
    for off in range(0x7C, end + 1, 312):
        pid = struct.unpack_from("<I", buf, off)[0]
        if pid == 0:
            break
        raw = int.from_bytes(buf[off : off + 54], "little")
        pos = (raw >> 269) & 0x0F
        name = buf[off + 54 : off + 115].split(b"\x00", 1)[0].decode("utf-8", "ignore").strip()
        players[pid] = (pos, name)
    return players


def _same_team_names(kname: str, bname: str) -> bool:
    kn = norm_team_name(kname)
    ka = ALIASES.get(kn, kn)
    bn = norm_team_name(bname)
    if kn == bn or ka == bn:
        return True
    if _norm_alnum(kname) == _norm_alnum(bname):
        return True
    for cand in (kn, ka):
        if len(cand) >= 4 and len(bn) >= 4 and (cand in bn or bn in cand):
            c_toks = {t for t in cand.split() if len(t) >= 4}
            b_toks = {t for t in bn.split() if len(t) >= 4}
            if c_toks & b_toks:
                return True
    return False


def match_klashman_files(
    tactics_dir: str,
    bmpes_teams: dict[int, str],
    tact_offsets: dict[int, int],
    archetype_map: dict[str, str] | None = None,
) -> tuple[list[dict], list[dict]]:
    """Safely match Klashman .PES2021_tactics files to verified BMPES team IDs."""
    by_norm: dict[str, list[tuple[int, str]]] = {}
    for btid, bname in bmpes_teams.items():
        if btid not in tact_offsets:
            continue
        by_norm.setdefault(norm_team_name(bname), []).append((btid, bname))

    same_id_matches: list[dict] = []
    remap_candidates: list[dict] = []
    skipped: list[dict] = []

    files = sorted(glob.glob(os.path.join(tactics_dir, "*.PES2021_tactics")))
    for path in files:
        stem = os.path.basename(path)[:-len(".PES2021_tactics")]
        if "-" not in stem:
            skipped.append({"file": os.path.basename(path), "reason": "bad_filename"})
            continue
        tid_s, kname = stem.split("-", 1)
        try:
            ktid = int(tid_s)
        except ValueError:
            skipped.append({"file": os.path.basename(path), "reason": "bad_tid"})
            continue
        if os.path.getsize(path) != 628:
            skipped.append({"file": os.path.basename(path), "reason": "bad_size"})
            continue

        if ktid in tact_offsets and ktid in bmpes_teams and _same_team_names(kname, bmpes_teams[ktid]):
            same_id_matches.append({
                "kind": "exact",
                "klash_tid": ktid,
                "klash_name": kname,
                "bmpes_tid": ktid,
                "bmpes_name": bmpes_teams[ktid],
                "path": path,
            })
            continue

        kn = norm_team_name(kname)
        ka = ALIASES.get(kn, kn)
        cands = by_norm.get(ka) or by_norm.get(kn) or []
        if len(cands) == 1:
            btid, bname = cands[0]
            remap_candidates.append({
                "kind": "remap",
                "klash_tid": ktid,
                "klash_name": kname,
                "bmpes_tid": btid,
                "bmpes_name": bname,
                "path": path,
            })
        else:
            reason = f"collision:{bmpes_teams[ktid]}" if ktid in bmpes_teams else "unmatched"
            skipped.append({
                "ktid": ktid,
                "kname": kname,
                "reason": reason,
            })

    # Prefer same-ID matches when resolving target BMPES tid uniqueness
    matched: list[dict] = []
    used_btids: set[int] = set()
    for m in same_id_matches:
        used_btids.add(m["bmpes_tid"])
        matched.append(m)
    for m in remap_candidates:
        if m["bmpes_tid"] in used_btids:
            skipped.append({
                "ktid": m["klash_tid"],
                "kname": m["klash_name"],
                "reason": f"duplicate_target:{m['bmpes_tid']}:{m['bmpes_name']}",
            })
            continue
        used_btids.add(m["bmpes_tid"])
        matched.append(m)

    if archetype_map:
        norm_archetypes = {norm_team_name(k): v for k, v in archetype_map.items()}
        for btid, bname in sorted(bmpes_teams.items()):
            if btid not in tact_offsets or btid in used_btids:
                continue
            fname = norm_archetypes.get(norm_team_name(bname))
            if not fname:
                continue
            fpath = os.path.join(tactics_dir, fname)
            if not os.path.isfile(fpath) or os.path.getsize(fpath) != 628:
                skipped.append({
                    "ktid": -1,
                    "kname": fname,
                    "reason": f"missing_archetype:{fname}",
                })
                continue
            used_btids.add(btid)
            matched.append({
                "kind": "archetype",
                "klash_tid": -1,
                "klash_name": fname[:-len(".PES2021_tactics")] if fname.endswith(".PES2021_tactics") else fname,
                "bmpes_tid": btid,
                "bmpes_name": bname,
                "path": fpath,
            })

    return matched, skipped


def permute_starting_xi(
    bmpes_rec: bytes,
    klash_rec: bytes,
    squad_pids: tuple[int, ...] = (),
    player_pos_map: dict[int, tuple[int, str]] | None = None,
) -> list[int]:
    """Reorder BMPES Starting XI squad slots `[484:495]` to fit Klashman's formation slots."""
    old_xi = list(bmpes_rec[484:495])
    n_outfield = 10
    cost = [[0.0] * n_outfield for _ in range(n_outfield)]
    p_map = player_pos_map or {}

    for i_idx in range(n_outfield):
        b_slot = i_idx + 1
        old_pos = bmpes_rec[4 + b_slot]
        if old_pos > 12:
            old_pos = 5
        old_y = bmpes_rec[16 + 2 * b_slot]
        sq = old_xi[b_slot]
        db_pos = old_pos
        if sq < len(squad_pids):
            pid = squad_pids[sq]
            if pid in p_map and p_map[pid][0] <= 12:
                db_pos = p_map[pid][0]

        for j_idx in range(n_outfield):
            k_slot = j_idx + 1
            k_pos = klash_rec[4 + k_slot]
            if k_pos > 12:
                k_pos = 5
            k_y = klash_rec[16 + 2 * k_slot]
            cost[i_idx][j_idx] = (
                1.0 * POS_DIST[old_pos][k_pos]
                + 0.4 * POS_DIST[db_pos][k_pos]
                + 0.01 * abs(old_y - k_y) / 100.0
            )

    full = 1 << n_outfield
    inf = 1e18
    dp = [inf] * full
    parent = [(-1, -1)] * full
    dp[0] = 0.0

    for mask in range(full):
        if dp[mask] >= inf:
            continue
        i_idx = mask.bit_count()
        if i_idx >= n_outfield:
            continue
        base = dp[mask]
        row = cost[i_idx]
        for j_idx in range(n_outfield):
            if mask & (1 << j_idx):
                continue
            nmask = mask | (1 << j_idx)
            cand = base + row[j_idx]
            if cand < dp[nmask]:
                dp[nmask] = cand
                parent[nmask] = (mask, j_idx)

    assign = [0] * n_outfield
    cur = full - 1
    while cur > 0:
        prev, j_idx = parent[cur]
        i_idx = prev.bit_count()
        assign[i_idx] = j_idx
        cur = prev

    new_xi = [old_xi[0]] + [0] * n_outfield
    for i_idx, j_idx in enumerate(assign):
        new_xi[j_idx + 1] = old_xi[i_idx + 1]

    if sorted(new_xi) != sorted(old_xi) or new_xi[0] != old_xi[0]:
        raise AssertionError("Starter permutation invariant violated")
    return new_xi


def _is_targeted_adv_instr(instr: int, arg: int) -> bool:
    if instr == 0:
        return False
    if (arg & 0xFFFFFF00) == 0xFFFFFF00 and (arg & 0xFF) != 0:
        return True
    return instr in {8, 10, 14, 15} and arg not in (0, 0xFF, 0xFFFFFF00, 0xFFFFFFFF)


def inject_single_team_tactics(
    bmpes_rec: bytes,
    klash_rec: bytes,
    squad_pids: tuple[int, ...] = (),
    player_pos_map: dict[int, tuple[int, str]] | None = None,
) -> tuple[bytes, dict]:
    """Inject pure tactical blocks `[4:484]` and `[534:540]`, preserving BMPES roster/roles."""
    out = bytearray(bmpes_rec)
    out[4:484] = klash_rec[4:484]
    out[534:540] = klash_rec[534:540]

    old_xi = list(bmpes_rec[484:495])
    new_xi = permute_starting_xi(bmpes_rec, klash_rec, squad_pids, player_pos_map)
    out[484:495] = bytes(new_xi)

    k_xi = list(klash_rec[484:495])
    adv_remapped = 0
    adv_cleared = 0
    for boff in (112, 272, 432):
        for slot in range(4):
            off = boff + slot * 8
            instr, arg = struct.unpack_from("<II", out, off)
            if not _is_targeted_adv_instr(instr, arg):
                continue
            k_sq = arg & 0xFF
            if k_sq in k_xi:
                mapped_sq = new_xi[k_xi.index(k_sq)]
                if mapped_sq != 255:
                    struct.pack_into("<II", out, off, instr, (arg & 0xFFFFFF00) | mapped_sq)
                    adv_remapped += 1
                    continue
            struct.pack_into("<II", out, off, 0, 0xFFFFFF00)
            adv_cleared += 1

    return bytes(out), {
        "xi_changed": new_xi != old_xi,
        "old_xi": old_xi,
        "new_xi": new_xi,
        "adv_remapped": adv_remapped,
        "adv_cleared": adv_cleared,
    }


def _team_league_labels(ce_bytes: bytes, leagues_cfg: dict[int, dict]) -> dict[int, str]:
    cid_rank = {cid: idx for idx, cid in enumerate(leagues_cfg.keys())}
    team_cid: dict[int, int] = {}
    for i in range(0, len(ce_bytes), 12):
        tid, _eid, flags = struct.unpack_from("<III", ce_bytes, i)
        cid = flags & 0xFF
        if tid >= 100 and cid in leagues_cfg:
            if tid not in team_cid or cid_rank[cid] < cid_rank[team_cid[tid]]:
                team_cid[tid] = cid
    return {tid: leagues_cfg[cid]["name"] for tid, cid in team_cid.items()}


def apply_tactics_to_edit_buffer(
    buf: bytearray,
    tactics_dir: str,
    ce_bytes: bytes | None = None,
    leagues_cfg: dict[int, dict] | None = None,
    archetype_map: dict[str, str] | None = None,
) -> dict:
    """Apply Klashman tactical presets to matched teams in-place inside decrypted EDIT buffer."""
    bmpes_teams = parse_teams(buf)
    tact_offsets = parse_tactics(buf)
    squads = parse_squads(buf)
    player_pos_map = parse_player_positions(buf)

    matched, skipped = match_klashman_files(
        tactics_dir, bmpes_teams, tact_offsets, archetype_map=archetype_map
    )
    team_league = (
        _team_league_labels(ce_bytes, leagues_cfg)
        if ce_bytes is not None and leagues_cfg is not None
        else {}
    )

    sample_tids = {100, 101, 102, 103, 108, 109, 137, 1247, 1248}
    exact_count = 0
    remap_count = 0
    archetype_count = 0
    xi_reordered = 0
    adv_remapped_total = 0
    adv_cleared_total = 0
    by_league: dict[str, int] = {}
    remapped_list: list[tuple[int, str, int, str]] = []
    archetypes_applied: list[tuple[int, str, str]] = []
    samples: list[dict] = []

    for m in matched:
        btid = m["bmpes_tid"]
        off = tact_offsets[btid]
        bmpes_rec = bytes(buf[off : off + 628])
        with open(m["path"], "rb") as f:
            klash_rec = f.read()

        sq_pids = squads.get(btid, ())
        new_rec, info = inject_single_team_tactics(bmpes_rec, klash_rec, sq_pids, player_pos_map)
        buf[off : off + 628] = new_rec

        if m["kind"] == "exact":
            exact_count += 1
        elif m["kind"] == "archetype":
            archetype_count += 1
            archetypes_applied.append((btid, m["bmpes_name"], m["klash_name"]))
        else:
            remap_count += 1
            remapped_list.append((m["klash_tid"], m["klash_name"], btid, m["bmpes_name"]))

        if info["xi_changed"]:
            xi_reordered += 1
        adv_remapped_total += info["adv_remapped"]
        adv_cleared_total += info["adv_cleared"]

        if btid < 100 or (1000 <= btid <= 1600 and btid not in team_league):
            lbl = "National Teams"
        else:
            lbl = team_league.get(btid, "Other Clubs / Misc")
        by_league[lbl] = by_league.get(lbl, 0) + 1

        if btid in sample_tids:
            lineup = []
            for j in range(11):
                sq = info["new_xi"][j]
                pid = sq_pids[sq] if sq < len(sq_pids) else 0
                db_pos, pname = player_pos_map.get(pid, (99, f"pid={pid}"))
                lineup.append((
                    POS_NAMES.get(new_rec[4 + j], str(new_rec[4 + j])),
                    pname or f"pid={pid}",
                    POS_NAMES.get(db_pos, str(db_pos)),
                ))
            samples.append({
                "tid": btid,
                "name": m["bmpes_name"],
                "lineup": lineup,
            })

    return {
        "bmpes_teams_total": len(bmpes_teams),
        "tactics_records_total": len(tact_offsets),
        "matched_total": len(matched),
        "exact_count": exact_count,
        "remap_count": remap_count,
        "archetype_count": archetype_count,
        "skipped_count": len(skipped),
        "xi_reordered": xi_reordered,
        "adv_remapped": adv_remapped_total,
        "adv_cleared": adv_cleared_total,
        "by_league": dict(sorted(by_league.items(), key=lambda kv: (-kv[1], kv[0]))),
        "remapped": sorted(remapped_list, key=lambda x: x[2]),
        "archetypes": sorted(archetypes_applied, key=lambda x: x[1]),
        "skipped": skipped,
        "samples": sorted(samples, key=lambda x: x["tid"]),
    }


def _print_report(report: dict) -> None:
    print(
        f"Klashman tactics: matched={report['matched_total']} "
        f"(exact={report['exact_count']}, remapped={report['remap_count']}, "
        f"archetypes={report.get('archetype_count', 0)}), "
        f"skipped={report['skipped_count']}, xi_reordered={report['xi_reordered']}, "
        f"adv_remapped={report['adv_remapped']}, adv_cleared={report['adv_cleared']}"
    )
    print("\nMatched by league/group:")
    for lbl, cnt in report["by_league"].items():
        print(f"  {lbl:<24}: {cnt}")

    print(f"\nRemapped teams ({len(report['remapped'])}):")
    for ktid, kn, btid, bn in report["remapped"]:
        print(f"  FL26 {ktid:>5} ({kn}) -> BMPES {btid:>5} ({bn})")

    archetypes = report.get("archetypes", [])
    if archetypes:
        print(f"\nArchetype teams ({len(archetypes)}):")
        for btid, bn, aname in archetypes:
            print(f"  BMPES {btid:>5} ({bn}) <- {aname}")

    collisions = [s for s in report["skipped"] if str(s.get("reason", "")).startswith("collision:")]
    print(f"\nProtected same-ID collisions ({len(collisions)}):")
    for c in collisions:
        print(f"  SKIP {c['ktid']:>5} ({c['kname']}) != BMPES ({c['reason'].split(':', 1)[1]})")

    unmatched = [s for s in report["skipped"] if s.get("reason") == "unmatched"]
    if unmatched:
        print(f"\nUnmatched ({len(unmatched)}):")
        for u in unmatched:
            print(f"  {u.get('ktid', '?'):>5}: {u.get('kname', u.get('file'))}")

    if report["samples"]:
        print("\nSample starter-to-formation checks:")
        for sp in report["samples"]:
            slots = ", ".join(f"{slot_p}:{pname}({db_p})" for slot_p, pname, db_p in sp["lineup"])
            print(f"  [{sp['tid']}] {sp['name']}: {slots}")


def main() -> None:
    from bmpes_balance import atomic_write_bytes, sha256_bytes

    ap = argparse.ArgumentParser(description="Inject Klashman 26/27 tactical presets into BMPES EDIT00000000")
    ap.add_argument("--config", default=os.path.join(HERE, "config.json"))
    ap.add_argument("--edit", help="Override EDIT00000000 path")
    ap.add_argument("--pesdb", help="Override pesdb directory")
    ap.add_argument("--tactics-dir", help="Override folder containing *.PES2021_tactics files")
    ap.add_argument("--dry-run", action="store_true", help="Analyze only (default if --apply omitted)")
    ap.add_argument("--apply", action="store_true", help="Write changes (creates .tactics.bak backup)")
    args = ap.parse_args()

    with open(args.config, encoding="utf-8") as f:
        cfg = json.load(f)

    edit_path = os.path.expanduser(args.edit or cfg["edit_path"])
    pesdb_dir = os.path.expanduser(args.pesdb or cfg["pesdb_dir"])
    tactics_dir = os.path.expanduser(args.tactics_dir or cfg["tactics_dir"])
    ce_path = os.path.join(pesdb_dir, "CompetitionEntry.bin")
    manifest_path = os.path.join(HERE, "applied_manifest.json")

    print(f"Mode: {'APPLY' if args.apply else 'DRY-RUN'}")
    print(f"EDIT: {edit_path}")
    print(f"Tactics dir: {tactics_dir}")

    with open(edit_path, "rb") as f:
        edit_blob = f.read()

    parts = decrypt_pes21_bytes(edit_blob)
    buf = bytearray(parts["data"])

    ce_bytes = None
    leagues_cfg = {int(k): v for k, v in cfg.get("leagues", {}).items()}
    if os.path.exists(ce_path):
        with open(ce_path, "rb") as f:
            ce_bytes = zlib.decompress(f.read()[16:])

    report = apply_tactics_to_edit_buffer(
        buf,
        tactics_dir,
        ce_bytes=ce_bytes,
        leagues_cfg=leagues_cfg,
        archetype_map=cfg.get("tactics_archetypes"),
    )
    _print_report(report)

    if args.apply:
        ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        backup_path = f"{edit_path}.{ts}.tactics.bak"
        shutil.copy2(edit_path, backup_path)
        parts["data"] = bytes(buf)
        new_edit_blob = encrypt_pes21_parts(parts)
        atomic_write_bytes(edit_path, new_edit_blob)

        pes21_hook_synced = False
        game_dir = os.path.expanduser(cfg.get("game_dir", "")) if cfg.get("game_dir") else ""
        pes21_hook_dir = os.path.join(game_dir, "PES21_Hook") if game_dir else ""
        if (
            cfg.get("sync_pes21_hook_edit", True)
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

        manifest_data: dict = {}
        if os.path.exists(manifest_path):
            with open(manifest_path, encoding="utf-8") as f:
                manifest_data = json.load(f)
        manifest_data.update({
            "edit_path": edit_path,
            "edit_sha256_after": sha256_bytes(new_edit_blob),
            "tactics_applied_at": ts,
            "tactics_matched": report["matched_total"],
            "tactics_backup": backup_path,
            "pes21_hook_synced": pes21_hook_synced,
        })
        atomic_write_bytes(manifest_path, json.dumps(manifest_data, indent=2).encode("utf-8"))
        print(f"\nApplied! Backup saved to: {backup_path}")
    else:
        print("\nDry-run complete. Use --apply to write changes.")


if __name__ == "__main__":
    main()
