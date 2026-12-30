"""Idempotent anchor-based synchronizer for PES 2021 Sider configuration (sider.ini)."""

from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import shutil
from typing import Any

HERE = os.path.dirname(os.path.abspath(__file__))

_CPK_ROOT_RE = re.compile(r'^\s*cpk\.root\s*=\s*"([^"]+)"', re.IGNORECASE)
_LUA_MODULE_RE = re.compile(r'^\s*lua\.module\s*=\s*"([^"]+)"', re.IGNORECASE)
_LUA_FLAG_RE = re.compile(r'^\s*(lua\.enabled|luajit\.ext\.enabled)\s*=\s*(\S+)', re.IGNORECASE)


def atomic_write_bytes(path: str, data: bytes) -> None:
    """Atomically write bytes to *path* via a sibling temporary file."""
    tmp_path = f"{path}.tmp"
    with open(tmp_path, "wb") as f:
        f.write(data)
    os.replace(tmp_path, path)


def _norm_rel(value: str) -> str:
    """Normalize relative Windows/Sider paths for case- and slash-insensitive matching."""
    return value.strip().replace("/", "\\").lower()


def _is_active_line(line: str) -> bool:
    stripped = line.lstrip()
    return bool(stripped) and not stripped.startswith(";")


def _match_entry(line: str, kind: str) -> str | None:
    if not _is_active_line(line):
        return None
    pattern = _CPK_ROOT_RE if kind == "cpk" else _LUA_MODULE_RE
    m = pattern.match(line)
    return m.group(1) if m else None


def _exists_on_disk(game_dir: str, entry: str, kind: str) -> bool:
    rel = entry.replace("/", os.sep).replace("\\", os.sep)
    if kind == "cpk":
        return os.path.exists(os.path.normpath(os.path.join(game_dir, rel)))
    return os.path.isfile(os.path.normpath(os.path.join(game_dir, "modules", rel)))


def _format_entry(entry: str, kind: str) -> str:
    key = "cpk.root" if kind == "cpk" else "lua.module"
    return f'{key} = "{entry}"'


def _find_anchor_index(lines: list[str], kind: str, anchor: str | None) -> int | None:
    if not anchor:
        return None
    target = _norm_rel(anchor)
    for idx, line in enumerate(lines):
        val = _match_entry(line, kind)
        if val is not None and _norm_rel(val) == target:
            return idx
    return None


def _last_entry_index(lines: list[str], kind: str) -> int | None:
    last_idx = None
    for idx, line in enumerate(lines):
        if _match_entry(line, kind) is not None:
            last_idx = idx
    return last_idx


def _apply_groups(
    lines: list[str],
    groups: list[dict[str, Any]],
    kind: str,
    game_dir: str | None,
    stats: dict[str, Any],
) -> tuple[list[str], int]:
    """Insert missing *cpk* or *lua* entries at their configured anchors."""
    active_norm = {
        _norm_rel(val)
        for line in lines
        if (val := _match_entry(line, kind)) is not None
    }
    added_count = 0

    for group in groups:
        position = (group.get("position") or "end").lower()
        anchor = group.get("anchor")
        pending_lines: list[str] = []

        for entry in group.get("entries", []):
            norm_entry = _norm_rel(entry)
            if norm_entry in active_norm:
                stats["already_present"] += 1
                if game_dir is not None and not _exists_on_disk(game_dir, entry, kind):
                    stats["missing_on_disk"].append(entry)
                continue
            if game_dir is not None and not _exists_on_disk(game_dir, entry, kind):
                stats["missing_on_disk"].append(entry)
                continue
            pending_lines.append(_format_entry(entry, kind))
            active_norm.add(norm_entry)
            added_count += 1

        if not pending_lines:
            continue

        anchor_idx = _find_anchor_index(lines, kind, anchor) if position in ("before", "after") else None
        if anchor_idx is not None:
            insert_idx = anchor_idx if position == "before" else anchor_idx + 1
        else:
            last_idx = _last_entry_index(lines, kind)
            if last_idx is not None:
                insert_idx = last_idx + 1
            else:
                insert_idx = len(lines)
                while insert_idx > 0 and not lines[insert_idx - 1].strip():
                    insert_idx -= 1

        lines[insert_idx:insert_idx] = pending_lines

    return lines, added_count


def patch_sider_ini_text(
    ini_text: str, sider_mods: dict[str, Any], game_dir: str | None = None
) -> tuple[str, dict[str, Any]]:
    """Apply configured Sider customizations idempotently to *ini_text*.

    Returns ``(updated_text, stats)`` while preserving original line endings and
    trailing newline semantics.
    """
    newline = "\r\n" if "\r\n" in ini_text else "\n"
    had_trailing_nl = ini_text.endswith("\n")
    lines = ini_text.splitlines()
    original_lines = list(lines)

    stats: dict[str, Any] = {
        "changed": False,
        "added_cpk": 0,
        "disabled_cpk": 0,
        "added_lua": 0,
        "disabled_lua": 0,
        "already_present": 0,
        "missing_on_disk": [],
        "lua_flags_updated": 0,
    }

    # 1. Ensure lua.enabled = 1 and luajit.ext.enabled = 1
    seen_flags: set[str] = set()
    for idx, line in enumerate(lines):
        if not _is_active_line(line):
            continue
        m = _LUA_FLAG_RE.match(line)
        if not m:
            continue
        key, val = m.group(1).lower(), m.group(2)
        seen_flags.add(key)
        if val != "1":
            lines[idx] = f"{key} = 1"
            stats["lua_flags_updated"] += 1

    missing_flags = [f"{k} = 1" for k in ("lua.enabled", "luajit.ext.enabled") if k not in seen_flags]
    if missing_flags:
        sider_sec_idx = next(
            (i for i, ln in enumerate(lines) if ln.strip().lower() == "[sider]"),
            None,
        )
        insert_at = sider_sec_idx + 1 if sider_sec_idx is not None else 0
        lines[insert_at:insert_at] = missing_flags
        stats["lua_flags_updated"] += len(missing_flags)

    # 2. Disable legacy/superseded cpk.root entries
    disable_set = {_norm_rel(p) for p in sider_mods.get("disable_cpk_roots", [])}
    if disable_set:
        for idx, line in enumerate(lines):
            val = _match_entry(line, "cpk")
            if val is not None and _norm_rel(val) in disable_set:
                lines[idx] = f";{line.lstrip()}"
                stats["disabled_cpk"] += 1

    # 2b. Disable conflicting/superseded lua.module entries
    disable_lua_set = {_norm_rel(p) for p in sider_mods.get("disable_lua_modules", [])}
    if disable_lua_set:
        for idx, line in enumerate(lines):
            val = _match_entry(line, "lua")
            if val is not None and _norm_rel(val) in disable_lua_set:
                lines[idx] = f";{line.lstrip()}"
                stats["disabled_lua"] += 1

    # 3. Insert anchored cpk.root and lua.module groups
    lines, added_cpk = _apply_groups(
        lines, sider_mods.get("cpk_roots", []), "cpk", game_dir, stats
    )
    stats["added_cpk"] = added_cpk

    lines, added_lua = _apply_groups(
        lines, sider_mods.get("lua_modules", []), "lua", game_dir, stats
    )
    stats["added_lua"] = added_lua

    stats["changed"] = lines != original_lines
    if not stats["changed"]:
        return ini_text, stats

    out_text = newline.join(lines)
    if had_trailing_nl:
        out_text += newline
    return out_text, stats


def sync_sider_ini(
    game_dir: str, sider_mods: dict[str, Any], apply: bool = False
) -> dict[str, Any]:
    """Read ``<game_dir>/sider.ini``, patch it, and optionally write with backup."""
    sider_ini_path = os.path.join(game_dir, "sider.ini")
    if not os.path.isfile(sider_ini_path):
        raise FileNotFoundError(f"sider.ini not found at {sider_ini_path}")

    with open(sider_ini_path, "r", encoding="utf-8-sig") as f:
        original_text = f.read()

    # Preserve UTF-8 BOM only if originally present
    with open(sider_ini_path, "rb") as fb:
        has_bom = fb.read(3) == b"\xef\xbb\xbf"

    updated_text, stats = patch_sider_ini_text(original_text, sider_mods, game_dir=game_dir)
    result: dict[str, Any] = {
        **stats,
        "sider_ini_path": sider_ini_path,
    }

    if apply and stats["changed"]:
        ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        backup_path = f"{sider_ini_path}.{ts}.bak"
        shutil.copy2(sider_ini_path, backup_path)
        payload = updated_text.encode("utf-8-sig" if has_bom else "utf-8")
        atomic_write_bytes(sider_ini_path, payload)
        result["backup_path"] = backup_path

    return result


def main() -> None:
    ap = argparse.ArgumentParser(description="Synchronize custom mods into PES 2021 sider.ini")
    ap.add_argument("--config", default=os.path.join(HERE, "config.json"), help="Path to config.json")
    ap.add_argument("--game-dir", help="Override PES 2021 installation folder containing sider.ini")
    ap.add_argument("--dry-run", action="store_true", help="Preview changes without modifying sider.ini")
    ap.add_argument("--apply", action="store_true", help="Write changes to sider.ini (creates .bak)")
    args = ap.parse_args()

    with open(args.config, "r", encoding="utf-8") as f:
        cfg = json.load(f)

    game_dir = os.path.expanduser(args.game_dir or cfg.get("game_dir", ""))
    if not game_dir:
        raise SystemExit("game_dir is required (--game-dir or config.json)")

    sider_mods = cfg.get("sider_mods", {})
    do_apply = bool(args.apply) and not bool(args.dry_run)
    report = sync_sider_ini(game_dir, sider_mods, apply=do_apply)

    print(f"sider.ini: {report['sider_ini_path']}")
    print(
        f"changed={report['changed']} added_cpk={report['added_cpk']} "
        f"disabled_cpk={report['disabled_cpk']} added_lua={report['added_lua']} "
        f"disabled_lua={report['disabled_lua']} "
        f"already_present={report['already_present']} "
        f"lua_flags_updated={report['lua_flags_updated']} "
        f"missing_on_disk={report['missing_on_disk']}"
    )
    if do_apply:
        if report.get("backup_path"):
            print(f"Applied! Backup saved to {report['backup_path']}")
        else:
            print("Already in sync; no changes written.")
    else:
        print("Dry-run complete. Use --apply to write changes.")


if __name__ == "__main__":
    main()
