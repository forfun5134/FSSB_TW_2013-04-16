#!/usr/bin/env python3
"""Generate the game-layer (7001-7110 + C2H/H2C) reference.

WARNING: this script is NOT the source of docs/game_layer.md.  The checked-in
file is hand-curated: it carries per-packet exe compose addresses, line
numbers and status notes that this generator does not produce (a plain run
would overwrite 1310 lines with 1200).  Treat the output as a *draft*: write
it to a scratch path via GAME_DOC_OUT and diff before copying anything back.


Sources:
  tools/game_dispatch.json  - sub_A28430 (0xA28430) id -> handler
  tools/structs2.json       - official handler payload reads/adds
  tools/master_table.json   - id -> official names / handlers
"""
import re, json, os

ROOT = "/home/user/FSSB_TW_2013-04-16"
os.chdir(ROOT)
OUT = os.environ.get('GAME_DOC_OUT', 'docs/game_layer.md')

master = json.load(open('tools/master_table.json'))
structs = json.load(open('tools/structs2.json'))
game_dispatch = json.load(open('tools/game_dispatch.json'))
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


def is_noise_type(ty):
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


def base_handler(h):
    return h.split(' (')[0].strip() if h else None


def fields_of(handler):
    b = base_handler(handler)
    if not b:
        return None
    e = structs.get(b)
    if not e:
        return None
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
    if '[' in ty:
        i = ty.index('[')
        return ty[:i].strip(), ty[i:]
    return ty.strip(), ''


def fmt_fields(fields, indent='  '):
    lines = []
    for ty, name, arr in fields:
        base, dim = split_ty(ty)
        if arr:
            dim = '[]'
        lines.append(f"{indent}{base} {name}{dim};")
    return lines


def load_defs(path):
    s = open(path, encoding='latin-1').read()
    return {n: int(v) for n, v in re.findall(r'#define\s+([A-Za-z0-9_]+)\s+(\d+)', s)}


defs = {}
defs.update(load_defs("/tmp/fssb/program/client/Current/Source/GameEx/PacketDef.h"))
defs.update(load_defs("/tmp/fssb/program/server/FSServer_Ver_0_8/GameServer/FSGameCommon.h"))


def resolve_ids(ids):
    out = []
    for i in ids:
        if i.isdigit():
            out.append(i)
        elif i in defs:
            out.append(f"{defs[i]} ({i})")
        else:
            out.append(i)
        if out[-1] in defs:
            pass
    return out


def payload_block(handler, label):
    """Return markdown lines for a handler's payload, or a placeholder."""
    r = fields_of(handler)
    if not r or not r[0]:
        return [f"- {label}: (無 handler / 未萃取)"]
    fields, e = r
    lines = [f"- {label}:", "```c"]
    lines += fmt_fields(fields)
    lines.append("```")
    if e.get('composer_ids'):
        lines.append(f"- 回應 ID: {', '.join(resolve_ids(e['composer_ids']))}")
        adds = [a for a in e.get('adds', [])
                if not is_noise_type(lookup_type(a[:-2] if a.endswith('[]') else a, e.get('types', {})))]
        if adds:
            lines.append("```c")
            for a in adds:
                arr = a.endswith('[]')
                nm = a[:-2] if arr else a
                ty = lookup_type(nm, e.get('types', {}))
                base, dim = split_ty(ty)
                if arr:
                    dim = '[]'
                lines.append(f"  {base} {nm}{dim};")
            lines.append("```")
    return lines


def name_of(pid):
    v = master.get(pid, {})
    return v.get('server') or v.get('client') or '?'


out = []
out.append("# 遊戲層封包（7001–7110、C2H/H2C）")
out.append("")
out.append("本文件整理**遊戲進行期**的封包：伺服器權威的 `S2C_*` / `C2S_*`（7001–7110），")
out.append("以及主機權威的 `C2H_*`（1000–1035、1050、1060、1101–1106、1200–1201）與")
out.append("`H2C_*`（2001、6500–6501、6600–6620）。")
out.append("資料來自 `FreeStyleU_DEVM.exe` 反編譯 + JCE 官方 FSSB 原始碼。")
out.append("")

# ---------------------------------------------------------------- architecture
out.append("## 1. 架構")
out.append("")
out.append("遊戲進行時有**兩條**封包路徑：")
out.append("")
out.append("1. **伺服器權威（TCP）**：`S2C_*` 7001–7110 由 server 發給所有 client；")
out.append("   `C2S_*` 7003–7108 由 client 發給 server。server 端 handler 在")
out.append("   `GameServer/CRoomProcessPacket.cpp`、`CProcessPacket.cpp`、`CLobbyProcessPacket.cpp`。")
out.append("2. **主機權威（P2P / host）**：`C2H_*`（client→host，1000–1035 等）與")
out.append("   `H2C_*`（host→client，2001、6600–6620）。角色移動/投籃/籃板/抄截等")
out.append("   由 host 轉發，不經 server。handler 在 `GameEx/LogicLayer_Game.cpp`、")
out.append("   `LogicLayer_Host.cpp`。")
out.append("")
out.append("> 官方 client 的 `CLogicLayer_Game::ProcessTCPPacket_Decompose` 只 switch 了")
out.append("> 一小部分 `S2C_*`；其餘 `S2C_*` 在官方 source 中沒有對應 handler（dead code），")
out.append("> 因此 **7001–7110 的 payload 以 server 端的 send/compose 程式碼為準**。")
out.append("")

# ---------------------------------------------------------------- dispatchers
out.append("## 2. 分派器（exe）")
out.append("")
out.append("| 位址 | 函式 | 用途 |")
out.append("|---|---|---|")
out.append("| 0xA25300 | `CLogicLayer_Game::sub_A25300` | 遊戲層 C2H/H2C 封包 handler（`this, id, buf`） |")
out.append("| 0xA28430 | `sub_A28430` | 遊戲層 `ProcessTCPPacket_Decompose`：UI 層 + 房間/遊戲 S2C/C2S |")
out.append("| 0x5ECE70 | `sub_5ECE70` | UI fallback（`LABEL_53` 展開的目標） |")
out.append("| 0xA4BE60 | `sub_A4BE60` | UI/介面層（72 case） |")
out.append("| 0xA60CD0 | `sub_A60CD0` | 主要遊戲封包（263 key / 91 handler） |")
out.append("")
out.append("`sub_A28430` 分兩層：第一層 `v21`（UI/介面，6017–15010），第二層 `v14`")
out.append("（房間/遊戲，3008–10023、7013–7112），且 `*(this+352) != 1` 才走第二層")
out.append("（推測 `this+352` 為 `m_nPlayerNum`，對應官方 `ProcessTCPPacket_Decompose` 的")
out.append("`if( m_nPlayerNum == 1 ) break;`，即 observer 不處理第二層）。")
out.append("")

# ---------------------------------------------------------------- sub_A28430 table
out.append("## 3. `sub_A28430` ID → handler")
out.append("")
out.append("由 `tools/parse_game_dispatch.py` 剖析 0xA28430 的 switch/if 產生")
out.append("（`tools/game_dispatch.json`）。`vtbl+N` 為 `(*this)[N]` virtual call。")
out.append("")
out.append("| ID | 官方名稱 | handler |")
out.append("|---|---|---|")


def sortkey(k):
    try:
        return (0, int(k))
    except ValueError:
        return (1, k)


for k in sorted(game_dispatch, key=sortkey):
    hs = game_dispatch[k]
    if k.startswith('(') or k in ('>', '>=', '<=', '<'):
        label = f"range {k}"
        nm = '—'
    elif k.isdigit():
        label = k
        nm = f"`{name_of(k)}`" if name_of(k) != '?' else '—'
    else:
        label = k
        nm = '—'
    out.append(f"| {label} | {nm} | `{'`, `'.join(hs)}` |")
out.append("")
out.append("> 註：`('> 1500)` / `('<= 1503)` 為 `1500 < v21 <= 1503`（即 1501–1503）→ UI；")
out.append("> `('>= 15005)` 為 `15005–15006` → UI；`15007–15009` 無 handler。")
out.append("")

# ---------------------------------------------------------------- C2S game
c2s_ids = [p for p in master if p.isdigit() and 7000 <= int(p) <= 7120 and master[p].get('dir') == 'C->S']
out.append("## 4. C->S 遊戲封包（7003–7108）")
out.append("")
for pid in sorted(c2s_ids, key=int):
    v = master[pid]
    out.append(f"### {pid} — {v.get('server') or v.get('client')}")
    if v.get('client') and v.get('server') and v['client'] != v['server']:
        out.append(f"- client 端名稱: `{v['client']}`")
    if v.get('srv_handler'):
        out.append(f"- server handler: `{v['srv_handler']}`")
        out += payload_block(v['srv_handler'], 'request payload')
    else:
        out.append("- server handler: (無)")
    if v.get('cli_handler'):
        out.append(f"- client handler: `{v['cli_handler']}`")
    out.append("")

# ---------------------------------------------------------------- S2C game
s2c_ids = [p for p in master if p.isdigit() and 7000 <= int(p) <= 7120 and master[p].get('dir') == 'S->C']
out.append("## 5. S->C 遊戲封包（7001–7110）")
out.append("")
for pid in sorted(s2c_ids, key=int):
    v = master[pid]
    out.append(f"### {pid} — {v.get('server') or v.get('client')}")
    if v.get('client') and v.get('server') and v['client'] != v['server']:
        out.append(f"- client 端名稱: `{v['client']}`")
    if v.get('cli_handler'):
        out.append(f"- client handler: `{v['cli_handler']}`")
        out += payload_block(v['cli_handler'], 'payload')
    else:
        out.append("- client handler: (無；官方 source 未實作)")
    if v.get('srv_handler'):
        out.append(f"- server handler: `{v['srv_handler']}`")
    if v.get('dec'):
        for d in v['dec']:
            out.append(f"- 分派: `{d['dispatcher']}` → `{d['handler']}` (via `{d['via']}`)")
    out.append("")

# ---------------------------------------------------------------- C2H / H2C
out.append("## 6. 主機權威封包（C2H / H2C）")
out.append("")
out.append("由 `tools/extract_structs2.py` 從官方 client `LogicLayer_Game.cpp` /")
out.append("`LogicLayer_Host.cpp` 的 `SendPacket_*`（adds）與 `ProcessPacket_*` /")
out.append("`ProcessPGPacket_*`（reads）萃取。")
out.append("")


def p2p_table(prefix):
    rows = []
    for name, entries in structs.items():
        for e in entries:
            for cid in e.get('composer_ids', []):
                if cid.startswith(prefix):
                    rows.append((cid, name, e))
    rows.sort()
    seen = set()
    for cid, name, e in rows:
        key = (cid, name, tuple(e.get('adds', [])))
        if key in seen:
            continue
        seen.add(key)
        num = f"{defs[cid]}" if cid in defs else "?"
        out.append(f"### {cid} ({num}) — {name}")
        out.append(f"- file: `{e.get('file')}`")
        if e.get('adds'):
            out.append("- 送出欄位 (adds):")
            out.append("```c")
            out.extend(fmt_fields([(lookup_type(a[:-2] if a.endswith('[]') else a, e.get('types', {})),
                                a[:-2] if a.endswith('[]') else a, a.endswith('[]'))
                               for a in e['adds']
                               if not is_noise_type(lookup_type(a[:-2] if a.endswith('[]') else a, e.get('types', {})))]))
            out.append("```")
        # find matching process (reads) in the same file
        proc = None
        base = (name.replace('SendPacket2C_', 'Process')
                    .replace('SendPacket_', 'ProcessPacket_')
                    .replace('SendPGPacket2C_', 'ProcessPGPacket_')
                    .replace('SendPGPacket_', 'ProcessPGPacket_'))
        if base in structs:
            for x in structs[base]:
                if x.get('file') == e.get('file') and x.get('reads'):
                    proc = (base, x)
                    break
        if proc:
            out.append(f"- 處理欄位 (reads, `{proc[0]}`):")
            out.append("```c")
            out.extend(fmt_fields([(lookup_type(r[:-2] if r.endswith('[]') else r, proc[1].get('types', {})),
                                r[:-2] if r.endswith('[]') else r, r.endswith('[]'))
                               for r in proc[1]['reads']
                               if not is_noise_type(lookup_type(r[:-2] if r.endswith('[]') else r, proc[1].get('types', {})))]))
            out.append("```")
        out.append("")


p2p_table('C2H_')
p2p_table('H2C_')

out.append("## 7. 已知缺口")
out.append("")
out.append("- 7001/7005/7007/7009/7011/7017/7021/7023/7037/7039/7041/7045/7054/7066/7068/7104/7110 等")
out.append("  `S2C_*` 在官方 client 中**沒有 handler**，payload 只能由 server 端 compose 程式碼推斷")
out.append("  （本文件 Chapter 5 標記「未實作」）。")
out.append("- exe 的 `sub_A28430` 只涵蓋部分 7001–7110（7013/7019/7043/7052/7063/7071/7073/7075/7102/7112），")
out.append("  其餘 game `S2C_*` 可能在未辨識的 vtable 路徑。")
out.append("- 7019/7071/7073/7075/7112 不在官方 `FSGameCommon.h`/`PacketDef.h`，屬 exe 版特有 ID。")
out.append("")

open(OUT, 'w').write('\n'.join(out))
print("wrote docs/game_layer.md")
