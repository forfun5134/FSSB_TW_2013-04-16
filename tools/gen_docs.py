#!/usr/bin/env python3
"""Generate markdown protocol reference from master_table.json + structs2.json."""
import re, json, os

ROOT = "/home/user/FSSB_TW_2013-04-16"
os.chdir(ROOT)

master = json.load(open('tools/master_table.json'))
structs = json.load(open('tools/structs2.json'))
try:
    global_types = json.load(open('tools/global_types.json'))
except Exception:
    global_types = {}

def guess_type(name):
    n = name
    if n.startswith('sz') or n.startswith('str'):
        return 'char[]'
    if n.startswith('dw'):
        return 'DWORD'
    if n.startswith('us') or n.startswith('w'):
        return 'WORD'
    if n.startswith('bt') or n.startswith('by'):
        return 'BYTE'
    if n.startswith('f'):
        return 'float'
    if n.startswith('i') or n.startswith('n'):
        return 'int'
    return '?'

def lookup_type(name, types):
    ty = types.get(name)
    if not ty or ty == '?':
        ty = global_types.get(name, '?')
    if (not ty or ty == '?') and not name.startswith('m_'):
        ty = guess_type(name)
    return ty

# name -> id maps from the official headers
def load_defs(path):
    s = open(path, encoding='latin-1').read()
    d = {}
    for n, v in re.findall(r'#define\s+([A-Za-z0-9_]+)\s+(\d+)', s):
        d[n] = int(v)
    return d

SRV = "/tmp/fssb/program/server/FSServer_Ver_0_8/GameServer/FSGameCommon.h"
CLI = "/tmp/fssb/program/client/Current/Source/GameEx/PacketDef.h"
defs = {}
defs.update(load_defs(CLI))
defs.update(load_defs(SRV))

def base_handler(h):
    if not h:
        return None
    return h.split(' (')[0].strip()

def is_noise_type(ty):
    """Class pointers and non-serialisable helper types are not payload fields."""
    if not ty or ty == '?':
        return False
    if '*' in ty:
        base = ty.replace('*', '').strip()
        if base in ('char', 'BYTE', 'unsigned char', 'void'):
            return False
        return True
    if ty in ('SString', 'SName', 'std::string'):
        return True
    return False

def fields_of(handler):
    b = base_handler(handler)
    if not b:
        return None
    e = structs.get(b)
    if not e:
        return None
    # prefer the entry whose file matches the handler string
    fname = handler.split('(')[-1].rstrip(')').strip() if '(' in handler else ''
    cand = [x for x in e if x['file'] == fname] or e
    cand = sorted(cand, key=lambda x: len(x.get('reads', [])), reverse=True)
    e = cand[0]
    types = e.get('types', {})
    out = []
    for r in e.get('reads', []):
        arr = r.endswith('[]')
        name = r[:-2] if arr else r
        ty = lookup_type(name, types)
        if is_noise_type(ty):
            continue
        out.append((ty, name, arr))
    return out, e

def split_ty(ty):
    """'char [N]' -> ('char', '[N]'); 'int' -> ('int', '')"""
    if '[' in ty:
        i = ty.index('[')
        return ty[:i].strip(), ty[i:]
    return ty.strip(), ''

def fmt_fields(fields):
    if not fields:
        return []
    lines = []
    for ty, name, arr in fields:
        base, dim = split_ty(ty)
        if arr:
            dim = '[]'
        lines.append(f"  {base} {name}{dim};")
    return lines

def resolve_ids(ids):
    out = []
    for i in ids:
        if i.isdigit():
            out.append(i)
        elif i in defs:
            out.append(f"{defs[i]} ({i})")
        else:
            out.append(i)
    return out

# group ids
c2s, s2c, other = [], [], []
for pid, v in master.items():
    d = v.get('dir', '')
    if d == 'C->S':
        c2s.append(pid)
    elif d == 'S->C':
        s2c.append(pid)
    else:
        other.append(pid)

def table(ids):
    lines = []
    for pid in sorted(ids, key=int):
        v = master[pid]
        name = v.get('server') or v.get('client') or '?'
        lines.append(f"### {pid} — {name}")
        if v.get('client') and v.get('server'):
            lines.append(f"- server name: `{v['server']}`")
            lines.append(f"- client name: `{v['client']}`")
        else:
            lines.append(f"- name: `{name}`")
        if v.get('cli_handler'):
            lines.append(f"- client handler: `{v['cli_handler']}`")
        if v.get('srv_handler'):
            lines.append(f"- server handler: `{v['srv_handler']}`")
        # payload
        if v.get('dir') == 'C->S':
            if v.get('srv_handler'):
                r = fields_of(v['srv_handler'])
                if r:
                    fields, e = r
                    lines.append("- request payload:")
                    lines.append("```c")
                    lines += fmt_fields(fields)
                    lines.append("```")
                    if e.get('adds') or e.get('composer_ids'):
                        lines.append("- response(s):")
                        if e.get('composer_ids'):
                            lines.append(f"  - ids: {', '.join(resolve_ids(e['composer_ids']))}")
                        adds = [a for a in e.get('adds', [])
                                if not is_noise_type(lookup_type(a[:-2] if a.endswith('[]') else a, e.get('types', {})))]
                        if adds:
                            lines.append("  - fields:")
                            lines.append("```c")
                            for a in adds:
                                arr = a.endswith('[]')
                                nm = a[:-2] if arr else a
                                ty = lookup_type(nm, e.get('types', {}))
                                base, dim = split_ty(ty)
                                if arr:
                                    dim = '[]'
                                lines.append(f"    {base} {nm}{dim};")
                            lines.append("```")
                else:
                    lines.append("- request payload: (none / not extracted)")
            else:
                lines.append("- request payload: (no server handler)")
        elif v.get('dir') == 'S->C':
            if v.get('cli_handler'):
                r = fields_of(v['cli_handler'])
                if r:
                    fields, e = r
                    lines.append("- payload:")
                    lines.append("```c")
                    lines += fmt_fields(fields)
                    lines.append("```")
                else:
                    lines.append("- payload: (none / not extracted)")
            else:
                lines.append("- payload: (no client handler)")
        else:
            # P2P / UDP / host 方向
            h = v.get('cli_handler') or v.get('srv_handler')
            r = fields_of(h) if h else None
            if r and r[0]:
                lines.append(f"- payload ({v.get('dir')}):")
                lines.append("```c")
                lines += fmt_fields(r[0])
                lines.append("```")
            else:
                lines.append(f"- payload ({v.get('dir')}): (none / not extracted)")
        if v.get('dec'):
            for d in v['dec']:
                lines.append(f"- decompiled: dispatcher `{d['dispatcher']}` handler `{d['handler']}` via `{d['via']}`")
        lines.append("")
    return lines

out = []
out.append("# FreeStyle 街頭籃球 (TW 2013-04-16) — 封包協議參考\n")
out.append("由 `FreeStyleU_DEVM.exe` (Hex-Rays 反編譯) 逆向，並以 JCE 官方 FSSB 原始碼")
out.append("(`iurymds/FreeStyleBasketball`) 的 `FSGameCommon.h` / `PacketDef.h` 交叉核對。\n")
out.append(f"- 封包 ID 總數: {len(master)}")
out.append(f"- C->S: {len(c2s)}  S->C: {len(s2c)}  其他: {len(other)}\n")
out.append("## 目錄\n")
out.append("1. [協定總覽](protocol_overview.md) — 連線握手、封包框架、加密、分派器")
out.append("2. [C->S 封包](packets_c2s.md) — 158 個")
out.append("3. [S->C 封包](packets_s2c.md) — 171 個")
out.append("4. [其他方向](packets_other.md) — 78 個")
out.append("5. [遊戲層封包](game_layer.md) — 7001–7110、C2H/H2C 主機權威封包")
out.append("6. [登入/大廳/房間流程](login_flow.md) — 封包時序與版本差異\n")
out.append("## 產生方式\n")
out.append("```")
out.append("python3 tools/extract_structs2.py   # 官方 source -> tools/structs2.json")
out.append("python3 tools/build_master.py       # 交鋒比對 -> tools/master_table.json")
out.append("python3 tools/gen_docs.py           # 產生本目錄 md")
out.append("python3 tools/parse_game_dispatch.py # 0xA28430 -> tools/game_dispatch.json")
out.append("python3 tools/gen_game_doc.py       # 產生 game_layer.md")
out.append("```\n")
out.append("## 主要工具\n")
out.append("- `tools/parse_packets.py` — 切分 59,141 個函式、統計封包活動")
out.append("- `tools/extract_all.py` / `tools/augment_dec.py` — 分派器 case→handler")
out.append("- `tools/build_master.py` — 官方↔反編譯 ID/handler 主表")
out.append("- `tools/extract_structs2.py` — handler 的 payload 讀寫序列與型別")
out.append("- `tools/parse_game_dispatch.py` — 遊戲層 0xA28430 分派器 ID→handler")
out.append("")
open('docs/README.md', 'w').write('\n'.join(out))

open('docs/packets_c2s.md', 'w').write("# C->S 封包（Client → Server）\n\n" + '\n'.join(table(c2s)))
open('docs/packets_s2c.md', 'w').write("# S->C 封包（Server → Client）\n\n" + '\n'.join(table(s2c)))
open('docs/packets_other.md', 'w').write("# 其他方向封包\n\n" + '\n'.join(table(other)))
print("wrote docs/README.md, packets_c2s.md, packets_s2c.md, packets_other.md")
print("c2s", len(c2s), "s2c", len(s2c), "other", len(other))
