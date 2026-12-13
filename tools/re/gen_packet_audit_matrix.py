#!/usr/bin/env python3
"""Generate the all-ID packet evidence index from reproducible RE inventories.

The tables are a compact cross-index, not a replacement for the detailed packet
appendices and not a declaration of server-side protocol semantics.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
RE_DIR = ROOT / "tools" / "re"
OUTPUT = ROOT / "docs" / "10-packet-audit-matrix.md"


def _load(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _escape(value: object) -> str:
    text = str(value).replace("\r", " ").replace("\n", " ")
    return text.replace("|", r"\|")


def _pid_key(key: str) -> tuple[int, int | str]:
    if key.startswith("var:"):
        try:
            return (1, int(key[4:], 16))
        except ValueError:
            return (1, key)
    try:
        return (0, int(key))
    except ValueError:
        return (2, key)


def _addresses(records: list[dict[str, Any]], *fields: str) -> list[str]:
    found: set[str] = set()
    for record in records:
        for field in fields:
            value = record.get(field)
            if value is None:
                continue
            for address in re.findall(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{8}(?![0-9A-Fa-f])", str(value)):
                found.add(address.upper())
    return sorted(found)


def _address_sample(records: list[dict[str, Any]], *fields: str, limit: int = 3) -> str:
    addresses = _addresses(records, *fields)
    if not addresses:
        return "—"
    sample = ", ".join(f"`0x{address}`" for address in addresses[:limit])
    if len(addresses) > limit:
        sample += f", … (+{len(addresses) - limit}; see JSON/appendix)"
    return sample


def _static_c2s_length(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _c2s_length_summary(pid: str, records: list[dict[str, Any]]) -> str:
    fixed = sorted({record.get("len") for record in records if _static_c2s_length(record.get("len"))})
    symbolic = len(records) - sum(1 for record in records if _static_c2s_length(record.get("len")))
    parts: list[str] = [f"analyzer-fixed {len(records) - symbolic}/{len(records)} sites"]
    if fixed:
        if len(fixed) <= 8:
            parts.append("fixed values " + ", ".join(f"{value}B" for value in fixed))
        else:
            parts.append(f"{len(fixed)} distinct fixed values ({fixed[0]}..{fixed[-1]}B)")
    if symbolic:
        parts.append(f"symbolic/non-static {symbolic}; formula retained in Appendix A/JSON")
    reviewed_branches = {
        "6330": "source-reviewed conditional branches 16/17B",
        "6343": "source-reviewed conditional branches 15/16B",
        "6345": "source-reviewed conditional branches 15/16B",
    }
    if pid in reviewed_branches:
        parts.append(reviewed_branches[pid])
    return "; ".join(parts)


def _s2c_bound_summary(records: list[dict[str, Any]]) -> str:
    read_bindings = sum(1 for record in records if record.get("reads"))
    bounds = sorted(
        {
            str(record.get("min_len"))
            for record in records
            if record.get("min_len") is not None
        },
        key=lambda value: (not value.isdigit(), int(value) if value.isdigit() else value),
    )
    if not bounds:
        bound_text = "no normalized bound"
    elif len(bounds) == 1:
        bound_text = f"min_len ≥{_escape(bounds[0])}"
    elif len(bounds) <= 3:
        bound_text = "min_len forms " + ", ".join(f"≥{_escape(value)}" for value in bounds)
    else:
        bound_text = f"{len(bounds)} distinct min_len forms; see Appendix B"
    return f"extracted read records in {read_bindings}/{len(records)} bindings; {bound_text}"


def _layer_neighbor_label(pid: int, layer_ids: set[int], base_ids: set[int]) -> str:
    items: list[str] = []
    for delta, sign in ((-1, "−1"), (1, "+1")):
        neighbor = pid + delta
        if neighbor not in layer_ids and neighbor not in base_ids:
            continue
        scope = "L/G" if neighbor in layer_ids else "base-only"
        if neighbor in layer_ids and neighbor in base_ids:
            scope = "L/G+base"
        items.append(f"{sign}→`{neighbor}` ({scope})")
    return ", ".join(items) if items else "—"


def _p2p_norm(layout: str) -> str:
    tokens: list[str] = []
    for token in layout.split():
        token = token.lstrip("?")
        token = re.sub(r"\*loop<[^>]*>", "*loop", token)
        token = re.sub(r"bytes\[dyn\([^)]*\)\]", "bytes[dyn]", token)
        tokens.append(token)
    return " ".join(tokens)


def _p2p_layouts(records: list[dict[str, Any]], path_key: str) -> set[str]:
    return {
        _p2p_norm(str(path.get("layout", "")))
        for record in records
        for path in record.get(path_key, [])
        if path.get("layout")
    }


def _p2p_direction_match(entry: dict[str, Any], pid: int) -> str:
    c2h_layouts = _p2p_layouts(entry.get("c2h", []), "paths")
    h2c_layouts = _p2p_layouts(entry.get("h2c", []), "paths")
    send_layouts = _p2p_layouts(entry.get("senders", []), "write_paths")
    if c2h_layouts and send_layouts:
        return "exact" if c2h_layouts & send_layouts else "mismatch"
    if h2c_layouts and send_layouts:
        return "exact" if h2c_layouts & send_layouts else "mismatch"
    return "no counterpart"


def _p2p_relay_match(entry: dict[str, Any], pid: int) -> str:
    relay_layouts: set[str] = set()
    for record in entry.get("c2h", []):
        for path in record.get("write_paths", []):
            layout = path.get("layout")
            ops = path.get("ops", [])
            if not layout or not any(op.get("pid") in (None, pid) for op in ops):
                continue
            if any(op.get("pid") not in (None, pid) for op in ops):
                continue
            relay_layouts.add(_p2p_norm(str(layout)))
    h2c_layouts = _p2p_layouts(entry.get("h2c", []), "paths")
    if not relay_layouts or not h2c_layouts:
        return "—"
    return "exact" if relay_layouts & h2c_layouts else "mismatch"


def _validate_inventory(inventory: dict[str, Any], tcp: dict[str, Any], p2p: dict[str, Any]) -> dict[str, int]:
    c2s = tcp["c2s"]
    c2s_records = [record for records in c2s.values() for record in records]
    inventory_c2s_counts: dict[str, int] = {}
    for site in inventory["tcp_c2s_sites"]:
        pid = site.get("pid")
        if isinstance(pid, int) and not isinstance(pid, bool):
            key = str(pid)
        elif pid is None:
            fn_addr = str(site.get("fn_addr", "")).removeprefix("0x").upper()
            if not re.fullmatch(r"[0-9A-F]{8}", fn_addr):
                raise ValueError(f"variable C2S site has invalid function address: {site!r}")
            key = f"var:{fn_addr}"
        else:
            raise ValueError(f"C2S site has a non-integer PID value: {site!r}")
        inventory_c2s_counts[key] = inventory_c2s_counts.get(key, 0) + 1
    if set(c2s) != set(inventory_c2s_counts):
        raise ValueError("TCP C2S layout keys differ from inventory send-site PID keys")
    if any(len(c2s[key]) != site_count for key, site_count in inventory_c2s_counts.items()):
        raise ValueError("TCP C2S layout record counts differ from inventory send-site counts")
    numeric_keys = [key for key in c2s if not key.startswith("var:")]
    numeric_records = [record for record in c2s_records if isinstance(record.get("pid"), int)
                       and not isinstance(record.get("pid"), bool)]
    static_records = sum(1 for record in c2s_records if _static_c2s_length(record.get("len")))
    layer_ids = inventory["tcp_s2c"]
    base_ids = inventory["tcp_s2c_base"]
    layer_bindings = sum(len(records) for records in layer_ids.values())
    base_actions = sum(len(actions) for actions in base_ids.values())
    p2p_inventory_handlers = inventory["p2p_handlers"]
    p2p_c2h_pid_keys = sum(1 for key in p2p_inventory_handlers if key.startswith("C2H:"))
    p2p_h2c_pid_keys = sum(1 for key in p2p_inventory_handlers if key.startswith("H2C:"))
    p2p_handler_routes = sum(len(routes) for routes in p2p_inventory_handlers.values())
    p2p_c2s_sites = inventory["p2p_c2s_sites"]
    p2p_numeric_sites = sum(1 for site in p2p_c2s_sites if isinstance(site.get("pid"), int)
                            and not isinstance(site.get("pid"), bool))
    p2p_analysis_c2h = sum(len(entry.get("c2h", [])) for entry in p2p.values())
    p2p_analysis_h2c = sum(len(entry.get("h2c", [])) for entry in p2p.values())
    p2p_sender_records = sum(len(entry.get("senders", [])) for entry in p2p.values())

    inventory_p2p_ids: set[str] = set()
    for direction_pid in p2p_inventory_handlers:
        direction, separator, pid_text = direction_pid.partition(":")
        if not separator or direction not in {"C2H", "H2C"}:
            raise ValueError(f"invalid P2P inventory direction/PID key: {direction_pid!r}")
        inventory_p2p_ids.add(str(int(pid_text)))
    sender_p2p_ids = {
        str(site["pid"]) for site in p2p_c2s_sites
        if isinstance(site.get("pid"), int) and not isinstance(site.get("pid"), bool)
    }
    if set(p2p) != inventory_p2p_ids | sender_p2p_ids:
        raise ValueError("P2P layout IDs differ from inventory handler/sender PID sets")
    if any(int(entry.get("pid", -1)) != int(pid) for pid, entry in p2p.items()):
        raise ValueError("P2P layout key and embedded PID disagree")
    p2p_matches: dict[str, int] = {"exact": 0, "mismatch": 0, "no counterpart": 0}
    relay_matches: dict[str, int] = {"exact": 0, "mismatch": 0}
    for key, entry in p2p.items():
        pid = int(key)
        p2p_matches[_p2p_direction_match(entry, pid)] += 1
        relay_status = _p2p_relay_match(entry, pid)
        if relay_status in relay_matches:
            relay_matches[relay_status] += 1

    counts = {
        "c2s_numeric_keys": len(numeric_keys),
        "c2s_variable_keys": sum(1 for key in c2s if key.startswith("var:")),
        "c2s_records": len(c2s_records),
        "c2s_numeric_records": len(numeric_records),
        "c2s_static_records": static_records,
        "s2c_layer_ids": len(layer_ids),
        "s2c_layer_bindings": layer_bindings,
        "s2c_base_ids": len(base_ids),
        "s2c_base_actions": base_actions,
        "s2c_overlap_ids": len(set(layer_ids) & set(base_ids)),
        "s2c_union_ids": len(set(layer_ids) | set(base_ids)),
        "p2p_ids": len(p2p),
        "p2p_handler_pid_keys": len(p2p_inventory_handlers),
        "p2p_c2h_pid_keys": p2p_c2h_pid_keys,
        "p2p_h2c_pid_keys": p2p_h2c_pid_keys,
        "p2p_handler_routes": p2p_handler_routes,
        "p2p_c2s_sites": len(p2p_c2s_sites),
        "p2p_numeric_sites": p2p_numeric_sites,
        "p2p_analysis_c2h_records": p2p_analysis_c2h,
        "p2p_analysis_h2c_records": p2p_analysis_h2c,
        "p2p_sender_records": p2p_sender_records,
        "p2p_exact": p2p_matches["exact"],
        "p2p_mismatch": p2p_matches["mismatch"],
        "p2p_no_counterpart": p2p_matches["no counterpart"],
        "p2p_relay_exact": relay_matches["exact"],
        "p2p_relay_mismatch": relay_matches["mismatch"],
    }
    expected = {
        "c2s_numeric_keys": 414,
        "c2s_variable_keys": 4,
        "c2s_records": 954,
        "c2s_numeric_records": 950,
        "c2s_static_records": 825,
        "s2c_layer_ids": 501,
        "s2c_layer_bindings": 1242,
        "s2c_base_ids": 69,
        "s2c_base_actions": 70,
        "s2c_overlap_ids": 47,
        "s2c_union_ids": 523,
        "p2p_ids": 111,
        "p2p_handler_pid_keys": 159,
        "p2p_c2h_pid_keys": 72,
        "p2p_h2c_pid_keys": 87,
        "p2p_handler_routes": 382,
        "p2p_c2s_sites": 208,
        "p2p_numeric_sites": 148,
        "p2p_analysis_c2h_records": 72,
        "p2p_analysis_h2c_records": 136,
        "p2p_sender_records": 148,
        "p2p_exact": 81,
        "p2p_mismatch": 1,
        "p2p_no_counterpart": 29,
        "p2p_relay_exact": 49,
        "p2p_relay_mismatch": 0,
    }
    if counts != expected:
        changed = {key: (expected[key], counts[key]) for key in expected if expected[key] != counts[key]}
        raise ValueError(f"packet inventory is outside the reviewed snapshot: {changed}")
    if set(tcp["s2c"]) != set(layer_ids):
        raise ValueError("TCP S2C layout and dispatcher PID sets differ")
    if any(len(tcp["s2c"].get(pid, [])) != len(records) for pid, records in layer_ids.items()):
        raise ValueError("TCP S2C layout binding count differs from dispatcher inventory")
    if set(tcp["s2c_base"]) != set(base_ids):
        raise ValueError("TCP S2C base layout and base dispatcher PID sets differ")
    if any(len(tcp["s2c_base"][pid]) != len(actions) for pid, actions in base_ids.items()):
        raise ValueError("TCP S2C base layout action counts differ from base dispatcher inventory")
    return counts


def _render_c2s(inventory: dict[str, Any], tcp: dict[str, Any]) -> list[str]:
    c2s = tcp["c2s"]
    layer_ids = {int(pid) for pid in inventory["tcp_s2c"]}
    base_ids = {int(pid) for pid in inventory["tcp_s2c_base"]}
    lines = [
        "## 2. C→S TCP sender inventory (all PID keys)",
        "",
        "這裡一列是一個分析器 PID key，不是一個網路封包或一個 sender。`sites` 是 `tcp_layouts.json` 的 send-site records；靜態長度只表示該 sender record 可化約的 payload bytes。symbolic expression、分支和 callsite 欄位以 Appendix A／JSON 為準。相鄰 S→C PID 僅列為搜尋線索。",
        "",
        "| C→S PID key | send sites | transport channel(s) | length audit | representative sender VA(s) | S→C `PID±1` neighbor candidate (not a reply claim) |",
        "|---:|---:|---|---|---|---|",
    ]
    for pid in sorted(c2s, key=_pid_key):
        records = c2s[pid]
        channels: dict[str, int] = {}
        for record in records:
            channel = str(record.get("channel", "unknown"))
            channels[channel] = channels.get(channel, 0) + 1
        channel_text = ", ".join(f"{_escape(name)}×{count}" for name, count in sorted(channels.items()))
        addresses = _address_sample(records, "fn_addr", "fn", limit=3)
        try:
            numeric_pid = int(pid)
            neighbors = _layer_neighbor_label(numeric_pid, layer_ids, base_ids)
        except ValueError:
            neighbors = "—"
        lines.append(
            f"| `{_escape(pid)}` | {len(records)} | {channel_text} | "
            f"{_escape(_c2s_length_summary(pid, records))} | {addresses} | {neighbors} |"
        )
    return lines


def _render_s2c(inventory: dict[str, Any], tcp: dict[str, Any]) -> list[str]:
    layer = inventory["tcp_s2c"]
    base = inventory["tcp_s2c_base"]
    lines = [
        "## 3. S→C TCP layer/global dispatcher inventory (all PIDs)",
        "",
        "`read records` 是抽取器在該 layer binding 上找到的 payload read entries 數量；`min_len` 是靜態讀取下界，不是 packet length。沒有抽出 read entry、`min_len=0`、轉 UI window 或 indirect/vtable route 均不得改寫成「可送空 payload」。Appendix B 逐 binding 保留 owner、handler VA、read operation 和公式。",
        "",
        "| S→C PID | layer/global bindings | distinct owners | extracted read-bearing bindings / min_len forms | representative handler VA(s) | separate base routine? |",
        "|---:|---:|---:|---|---|---|",
    ]
    for pid in sorted(layer, key=_pid_key):
        inv_bindings = layer[pid]
        layout_bindings = tcp["s2c"].get(pid, [])
        owners = sorted({str(binding.get("owner", "?")) for binding in inv_bindings})
        handler_addresses = _address_sample(layout_bindings, "handler", limit=3)
        bounds = _s2c_bound_summary(layout_bindings)
        base_mark = "yes; separate scope" if pid in base else "—"
        lines.append(
            f"| `{pid}` | {len(inv_bindings)} | {len(owners)} | {_escape(bounds)} | "
            f"{handler_addresses} | {base_mark} |"
        )
    return lines


def _base_addresses(actions: list[dict[str, Any]]) -> str:
    addresses = _addresses(actions, "stmt", "handler", "dispatcher")
    for action in actions:
        for call in action.get("calls", []):
            handler = call.get("handler")
            if handler:
                addresses.extend(re.findall(r"[0-9A-Fa-f]{8}", str(handler)))
    addresses = sorted({address.upper() for address in addresses})
    if not addresses:
        return "—"
    sample = ", ".join(f"`0x{address}`" for address in addresses[:3])
    if len(addresses) > 3:
        sample += f", … (+{len(addresses) - 3})"
    return sample


def _render_base(inventory: dict[str, Any], tcp: dict[str, Any]) -> list[str]:
    base = inventory["tcp_s2c_base"]
    layer = inventory["tcp_s2c"]
    lines = [
        "## 4. S→C base routine `sub_5EB290` (separate scope)",
        "",
        "此段完整列出 69 個 base PID／70 個 switch actions。它不是 69 個額外的 per-layer binding；47 個 PID 同時出現在 layer/global inventory，22 個是 base-only，兩者 union 為 523 個 PID。base 的 vtable/handoff route 仍須按 `docs/04` §1、Appendix B 的證據限制逐案判讀。",
        "",
        "| base PID | switch actions | scope overlap | representative route/callee VA(s) |",
        "|---:|---:|---|---|",
    ]
    for pid in sorted(base, key=_pid_key):
        actions = base[pid]
        overlap = "also in layer/global" if pid in layer else "base-only"
        lines.append(f"| `{pid}` | {len(actions)} | {overlap} | {_base_addresses(actions)} |")
    return lines


def _render_p2p(p2p: dict[str, Any], inventory: dict[str, Any]) -> list[str]:
    handlers = inventory["p2p_handlers"]
    lines = [
        "## 5. P2P application PID inventory (all IDs)",
        "",
        "`C2H`／`H2C` 指 client-to-host／host-to-client client code paths。`inventory routes` 是 dispatcher-to-handler route records；`function analyses` 是 `p2p_layouts.json` 按 PID/direction 去重後的 handler-function records（同一 handler VA 經多個 owner route 時只計一次；nested helper 資料不另計），故兩種計數不可互換。`send↔handler` 是 analyzer 正規化後的 layout-set intersection。它只證明靜態欄位操作序列存在交集，不證明函式 runtime 可達、封包方向實際角色、伺服器端 contract 或 stock-client capture。`relay↔H2C` 同樣是 client-source structural check。完整 fields/offsets/conditions 見 Appendix C。",
        "",
        "| P2P PID | C2H inventory routes | H2C inventory routes | C2H function analyses | H2C function analyses | analyzed sender records | sender↔handler static layout result | relay-write↔H2C result |",
        "|---:|---:|---:|---:|---:|---:|---|---|",
    ]
    for pid in sorted(p2p, key=_pid_key):
        entry = p2p[pid]
        numeric_pid = int(pid)
        c2h_routes = len(handlers.get(f"C2H:{pid}", []))
        h2c_routes = len(handlers.get(f"H2C:{pid}", []))
        lines.append(
            f"| `{pid}` | {c2h_routes} | {h2c_routes} | {len(entry.get('c2h', []))} | "
            f"{len(entry.get('h2c', []))} | {len(entry.get('senders', []))} | "
            f"{_p2p_direction_match(entry, numeric_pid)} | {_p2p_relay_match(entry, numeric_pid)} |"
        )
    return lines


def render_document() -> str:
    inventory = _load(RE_DIR / "inventory.json")
    tcp = _load(RE_DIR / "tcp_layouts.json")
    p2p = _load(RE_DIR / "p2p_layouts.json")
    counts = _validate_inventory(inventory, tcp, p2p)
    exe_hash = _sha256(ROOT / "FreeStyleU_DEVM.exe")
    decomp_hash = _sha256(ROOT / "FreeStyleU_DEVM.exe.c")
    s2c_no_read = sum(
        1 for pid in inventory["tcp_s2c"]
        if not any(binding.get("reads") for binding in tcp["s2c"].get(pid, []))
    )
    s2c_read_pids = counts["s2c_layer_ids"] - s2c_no_read
    header = [
        "# 10 — 全量封包證據矩陣（自動清冊索引）",
        "",
        "<!-- GENERATED BY tools/re/gen_packet_audit_matrix.py; edit the generator, not this file. -->",
        "",
        "> 本章把完整靜態 inventory 壓成可逐 PID 查找的總矩陣；詳細欄位、條件式寫入／讀取、handler VA、訊息字串及人工語義仍以 [附錄 A（C→S）](appendix-tcp-c2s.md)、[附錄 B（S→C）](appendix-tcp-s2c.md)、[附錄 C（P2P）](appendix-p2p.md) 與 01–09 章為準。這份矩陣是索引，不把 PID 鄰近、client reader/sender 或 analyzer 的 `min_len` 升格為 server request/reply contract。",
        "",
        "## 1. 範圍、來源與證據分層",
        "",
        "| 輸入／層次 | 識別資訊 | 用途與可證範圍 |",
        "|---|---|---|",
        f"| Client executable | `FreeStyleU_DEVM.exe`; SHA-256 `{exe_hash}` | 目標台服 client PE；`objdump`／原始 bytes 用於核對 opcode、data table、位元組序與反編譯分歧。 |",
        f"| Hex-Rays decompilation | `FreeStyleU_DEVM.exe.c`; 1,898,268 lines; SHA-256 `{decomp_hash}` | 靜態 control/data-flow、sender/reader、switch/vtable 和 cursor/length 公式；不等同動態可達性。 |",
        "| Generated RE indexes | `tools/re/index.json`, `inventory.json`, `tcp_layouts.json`, `p2p_layouts.json` | 依 `.c`／PE 自動抽出函式、TCP dispatcher/send sites、payload operation layouts 和 cross-check；需搭配源碼人工覆核。 |",
        "| Existing server/tests | `server/`、`server/test_smoke.py` | 證明目前 Python implementation 的本地 loopback/fake behavior；不是 stock client、官方 server 或網際網路相容性證據。 |",
        "",
        "### 矩陣術語（不可互換）",
        "",
        "- **C→S sender inventory**：client callsite 呼叫 `sub_C6E600`／觀察者 sender 的靜態記錄。PID key 數、send-site 數、handler 數是不同統計單位。",
        "- **S→C layer/global binding**：一個 PID 可綁多個 `CInterfaceLayer_*` dispatcher；不同層可能讀不同 payload schema。",
        "- **Base route**：`sub_5EB290` 的獨立範圍；不是自動複製到所有 layer。",
        "- **Analyzer-fixed / `min_len`**：工具可在目前控制流模型化約的長度或讀取下界。對 C→S 的 fixed bytes 也不能證明 runtime branch；S→C `min_len` 特別不是完整封包長度。",
        "- **Static layout match**：欄位寬度／序列正規化後有交集；不能證明函式被呼叫、該 sender 對應該 reader，或這是唯一 wire layout。",
        "- **缺少 client-side reader／server handler**：不等同 packet 不存在；反之有 reader/binding 也不等於完整 server contract。",
        "",
        "### 本輪可重現統計",
        "",
        f"- C→S：**{counts['c2s_numeric_keys']} numeric PID keys + {counts['c2s_variable_keys']} variable keys**；**{counts['c2s_records']} send-site records**（numeric-key {counts['c2s_numeric_records']}）；其中 **{counts['c2s_static_records']}/{counts['c2s_records']} analyzer-fixed lengths**，symbolic/non-static expressions 全保留於 Appendix A／JSON。",
        f"- S→C layer/global：**{counts['s2c_layer_ids']} PIDs / {counts['s2c_layer_bindings']} bindings**；有抽出 read entries 的 PID **{s2c_read_pids}**，無直接 read entries 的 PID **{s2c_no_read}**（不是 0B 結論）。",
        f"- S→C base `sub_5EB290`：**{counts['s2c_base_ids']} PIDs / {counts['s2c_base_actions']} actions**；overlap **{counts['s2c_overlap_ids']}**，union **{counts['s2c_union_ids']}**，另有 **{counts['s2c_base_ids'] - counts['s2c_overlap_ids']} base-only**。",
        f"- P2P：**{counts['p2p_ids']} IDs / {counts['p2p_handler_pid_keys']} distinct (direction,PID) keys ({counts['p2p_c2h_pid_keys']} C2H + {counts['p2p_h2c_pid_keys']} H2C)**，內含 **{counts['p2p_handler_routes']} dispatcher-to-handler route records**；composer inventory 為 **{counts['p2p_c2s_sites']} sites**（{counts['p2p_numeric_sites']} constant-PID）；layout analyzer 彙整 **{counts['p2p_analysis_c2h_records']} C2H / {counts['p2p_analysis_h2c_records']} H2C function records + {counts['p2p_sender_records']} sender records**（function analyses may include helper/sink）。static sender↔handler sets **{counts['p2p_exact']} exact / {counts['p2p_mismatch']} mismatch / {counts['p2p_no_counterpart']} no-counterpart**；relay-write↔H2C **{counts['p2p_relay_exact']} exact / {counts['p2p_relay_mismatch']} mismatch**。",
        "- `32118` 是 TCP send-failure report（`sub_C6E650`），不計入上列 954 個 `sub_C6E600`／`sub_C6E8E0` sender records。P2P outer transport、TCP `32100..32118` control plane 和 composer application PIDs 是不同 protocol layers，不能混成單一 PID table。",
        "",
        "### Evidence strength and unresolved boundaries",
        "",
        "| 證據 | 可以支持 | 不可以單獨支持 |",
        "|---|---|---|",
        "| PE bytes / `objdump` | 編碼指令、明確常數、資料表、呼叫目標、byte order、分支實際機器碼 | 未執行分支的 runtime 可達性；官服 server 的意圖。 |",
        "| Decompiled `.c` + xref / RTTI | 可閱讀的 client control/data flow、明確讀寫偏移與公式 | indirect/vtable edges 未解析時的完整動態路由；所有分支實際發生。 |",
        "| Generated inventory + source audit | 可重現的 PID/callsite/binding/layout 集合；人工 source-reviewed 的公式與 cross-check | analyzer 絕對無誤、client runtime、server request/reply semantics。 |",
        "| Python loopback / fake peer | 當前本地 server code 在測試輸入下的 wire bytes、state transitions、cleanup/regression | stock Windows client UI、真實 NAT/Internet、官方服務端行為。 |",
        "| Stock-client capture/runtime | 該指定 client/environment 的實際封包和可達路徑 | 不同版本、官方 server semantics、未測試的 branch。 |",
        "",
        "截至本次工作環境，沒有可用的 Windows/Wine runtime capture，沒有 pcap/pcapng/ETL 輸入，也沒有官方 server capture。Chapter 09 的外部證據 blockers 維持開放。",
        "",
    ]
    lines = header + _render_c2s(inventory, tcp)
    lines += ["", *_render_s2c(inventory, tcp)]
    lines += ["", *_render_base(inventory, tcp)]
    lines += ["", *_render_p2p(p2p, inventory)]
    lines += [
        "",
        "## 6. 已有文件中的 client-path cross-check 導覽",
        "",
        "以下是有明確 source/call-path 分析的閱讀入口。表格不是由 `PID±1` 自動配對，也不把 client static pairing 轉成未驗證的伺服器語義。",
        "",
        "| 路徑 | 交叉查閱內容 | 文件 |",
        "|---|---|---|",
        "| TCP 明文握手與加密切換 | `10 → 11 → 12`；`12` 本身仍明文，之後雙向加密 header 不對稱。 | [01 §2–6](01-tcp-transport.md) |",
        "| Login／Slot A/B/C | `1003/1023` 與 layer-specific `1004`；fresh Slot C `1031` re-auth 回 `1024`，不是一般 `1032` 創角回覆。 | [02](02-login-and-topology.md)、[06 §3–5](06-launch-channel-lobby.md) |",
        "| Channel／Lobby bootstrap | `6134→6135→6099⇄6100`、`6008→6007`、`15401→15402→6010→6009`；`PID-1` 只作 candidate 時明確標記。 | [06 §5–6](06-launch-channel-lobby.md)、[04 §1](04-tcp-packet-families.md) |",
        "| Room lifecycle | `8001→8002`、`8005→8006`、Room OnInit `6018/8023` 後才送 snapshot；`6020→6021`、`4001→4002` 等不只依數字鄰接。 | [07 §2–8](07-room.md) |",
        "| Match start／P2P setup | `6022` 後以 `32100..32115` 分階段交握，Host `32113`、Clients `32115` 就緒後才 `6025{0}`；client packet layouts 與 relay／fake-peer 測試分開標示。 | [03 §1](03-p2p-transport.md)、[07 §9](07-room.md) |",
        "| P2P application layouts | `1300` send/relay/read loop 結構已對帳；`6501` 仍是 25B sender candidate 對 22B H2C reader mismatch，runtime 可達性未證。 | [05](05-p2p-game-protocol.md)、[Appendix C](appendix-p2p.md) |",
        "| Residual questions | 未結案 issue、每項需要的 capture/source evidence 和停止推測的條件。 | [09](09-open-items-and-evidence.md) |",
        "",
        "## 7. Server porting guidance (evidence-aware)",
        "",
        "1. TCP codec 以 [01](01-tcp-transport.md) 與 `tools/re/tcp_codec.py` 為 byte-level oracle；不能把 client static PID neighbor 當 response map。",
        "2. Handler/schema 優先從明確 sender fields、各 layer 的 readers 和現有 Python loopback assertions 建立；same PID 的多層 reader 必須保持分開。",
        "3. 對 `symbolic/non-static` sender，移植 cursor formula／分支條件；不要把 analyzed display value 寫成固定 schema。",
        "4. 對無 read entries、轉 UI、base/vtable route 和 `no_counterpart` IDs，先記錄 unknown，不以空回覆或 guessed reply 填補。",
        "5. 每個 TS handler 測試至少分開記錄：(a) source evidence, (b) server implementation choice, (c) loopback byte/state regression, (d) stock-client verification status。",
        "",
        "---",
        "Generated by `python3 tools/re/gen_packet_audit_matrix.py` from the reviewed `inventory.json`, `tcp_layouts.json`, and `p2p_layouts.json`. Rebuild those first with the sequence in [tools/re/README.md](../tools/re/README.md).",
        "",
    ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail if the generated Markdown is stale")
    args = parser.parse_args(argv)
    generated = render_document()
    if args.check:
        if not OUTPUT.is_file() or OUTPUT.read_text(encoding="utf-8") != generated:
            print(f"STALE: {OUTPUT.relative_to(ROOT)}; run python3 tools/re/gen_packet_audit_matrix.py", file=sys.stderr)
            return 1
        print("PASS packet audit matrix: all C2S keys, S2C bindings/base routes, and P2P IDs match current reviewed inventories")
        return 0
    OUTPUT.write_text(generated, encoding="utf-8", newline="\n")
    print(f"Generated {OUTPUT.relative_to(ROOT)} ({len(generated.splitlines())} lines, {len(generated.encode('utf-8'))} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
