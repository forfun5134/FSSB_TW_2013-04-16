#!/usr/bin/env python3
"""Generate docs/packet_reference.md — the master packet index.

Cross-checks every packet ID found anywhere (official headers, exe dispatch,
master table) against the official server/client handlers and the extracted
payload tables (structs2.json).
"""
import json
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(ROOT)
TOOLS = os.path.join(ROOT, 'tools')
FSSB = os.environ.get('FSSB', '/tmp/fssb')

master = json.load(open(f'{TOOLS}/master_table.json'))
official = json.load(open(f'{TOOLS}/official_handlers.json'))
dispatch = json.load(open(f'{TOOLS}/dispatch_map.json'))
game_disp = json.load(open(f'{TOOLS}/game_dispatch.json'))
# Full 11-dispatcher extraction: used for the exe-dispatch *column* only.
# The ID union below still comes from the original map so the 683-id table
# does not absorb ids that are not official packet ids.
try:
    dispatch_full = json.load(open(f'{TOOLS}/dispatch_map_full.json'))
except (OSError, ValueError):
    dispatch_full = {}
structs = json.load(open(f'{TOOLS}/structs2.json'))
compose = json.load(open(f'{TOOLS}/compose_sites.json'))
try:
    gtypes = json.load(open(f'{TOOLS}/global_types.json'))
except Exception:
    gtypes = {}


def load_defs(path):
    out = {}
    if not os.path.exists(path):
        return out
    for n, v in re.findall(r'(?m)^[ \t]*#define\s+([A-Za-z0-9_]+)\s+(\d+)',
                           open(path, encoding='latin-1').read()):
        out[n] = int(v)
    return out


PKT_PREFIX = ('C2S', 'S2C', 'C2H', 'H2C', 'C2L', 'L2C', 'C2G', 'G2C',
              'S2H', 'H2S', 'C2M', 'M2C', 'S2L', 'L2S', 'C2R', 'R2C',
              'C2A', 'A2C')


def is_pkt(n):
    return n.startswith(PKT_PREFIX)


defs_all = {}
defs_all.update(load_defs(f'{FSSB}/program/client/Current/Source/GameEx/PacketDef.h'))
defs_all.update(load_defs(f'{FSSB}/program/server/FSServer_Ver_0_8/GameServer/FSGameCommon.h'))
defs = {n: i for n, i in defs_all.items() if is_pkt(n)}
name_of = {}
for n, i in defs.items():
    name_of.setdefault(i, []).append(n)

id2srv = {}
for name, (fname, func) in official.get('server', {}).items():
    if name in defs:
        id2srv[defs[name]] = (func, fname)
id2cli = {}
for name, (fname, func) in official.get('client', {}).items():
    if name in defs:
        id2cli[defs[name]] = (func, fname)

id2dec = {}
for disp, cases in dispatch.items():
    for k, v in cases.items():
        try:
            i = int(k)
        except ValueError:
            continue
        h = v.get('handlers') or []
        if v.get('goto'):
            h = h + [f"goto:{v['goto']}"]
        id2dec.setdefault(i, []).append(f'{disp}:{",".join(h)}')
for k, v in game_disp.items():
    try:
        i = int(k)
    except ValueError:
        continue
    id2dec.setdefault(i, []).append('game:' + ','.join(v))

id2dec_full = {}
for disp, cases in dispatch_full.items():
    for k, v in cases.items():
        try:
            i = int(k)
        except ValueError:
            continue
        h = v.get('handlers') or []
        if v.get('goto'):
            h = h + [f"goto:{v['goto']}"]
        id2dec_full.setdefault(i, []).append(
            disp + ':' + ','.join(h))


def guess_type(n):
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
        ty = gtypes.get(name, '?')
    if (not ty or ty == '?') and not name.startswith('m_'):
        ty = guess_type(name)
    return ty


def noise(ty):
    if not ty or ty == '?':
        return False
    if '*' in ty:
        base = ty.replace('*', '').strip()
        return base not in ('char', 'BYTE', 'unsigned char', 'void')
    return ty in ('SString', 'SName', 'std::string')


def fields(handler, kind):
    """handler like 'Process_X (File.cpp)' -> list of (type,name,array)."""
    if not handler:
        return []
    base = handler.split(' (')[0].strip()
    fname = handler.split('(')[-1].rstrip(')').strip() if '(' in handler else ''
    e = structs.get(base)
    if not e:
        return []
    cand = [x for x in e if x['file'] == fname] or e
    cand = sorted(cand, key=lambda x: len(x.get(kind, [])), reverse=True)
    e = cand[0]
    types = e.get('types', {})
    out = []
    for r in e.get(kind, []):
        arr = r.endswith('[]')
        nm = r[:-2] if arr else r
        ty = lookup_type(nm, types)
        if noise(ty):
            continue
        out.append((ty, nm, arr))
    return out


def fmt(fields_):
    lines = []
    for ty, nm, arr in fields_:
        base = ty.split('[')[0].strip()
        lines.append(f'{base} {nm}{"[]" if arr else ""};')
    return lines


def payload_summary(handler, kind):
    f = fields(handler, kind)
    if not f:
        return ''
    return ', '.join(f'{t.split("[")[0].strip()} {n}{"[]" if a else ""}'
                     for t, n, a in f)


# ---------------------------------------------------------------- purpose map
PURPOSE = {
    'C2S': 'client → server 請求',
    'S2C': 'server → client 回覆/通知',
    'C2H': 'client → host（主機權威）',
    'H2C': 'host → client（主機權威）',
    'C2L': 'client → login server',
    'L2C': 'login server → client',
    'C2G': 'client → game server',
    'G2C': 'game server → client',
}


def purpose(name, dir_):
    for p, d in PURPOSE.items():
        if name.startswith(p):
            return d
    return ''


ids = set()
for x in list(master) + list(name_of) + list(id2dec):
    try:
        ids.add(int(x))
    except (TypeError, ValueError):
        pass

out = []
out.append('# 封包總表（Packet Reference）')
out.append('')
out.append('本文件是 `FreeStyleU_DEVM.exe`（TW 2013-04-16）↔ 伺服器協議的**主索引**。')
out.append('所有 ID 都由以下來源交叉確認：')
out.append('')
out.append('- 官方 server `GameServer/FSGameCommon.h`、client `GameEx/PacketDef.h` 的 `#define`')
out.append('- 官方 handler：`official_handlers.json`（server/client）')
out.append('- exe 分派器：`dispatch_map_full.json`（全部 11 個已驗證分派器，'
           '含 `v -= base` 偏移還原）')
out.append('- payload：`structs2.json`（官方 handler 的 `Read`/`Add` 欄位）')
out.append('')
out.append('方向由官方名稱前綴（`C2S`/`S2C`/`C2H`/`H2C`）與 handler 所在檔案決定。')
out.append('')

out.append('## 1. 統計')
out.append('')
n_name = sum(1 for i in ids if name_of.get(i))
n_srv = sum(1 for i in ids if id2srv.get(i))
n_cli = sum(1 for i in ids if id2cli.get(i))
n_dec = sum(1 for i in ids if id2dec_full.get(i))
def _dir_of(i):
    names = name_of.get(i, [])
    m = master.get(str(i), {})
    if m.get('dir'):
        return m['dir']
    if any(n.startswith('C2') for n in names):
        return 'C->S'
    if any(n.startswith('S2') for n in names):
        return 'S->C'
    return '?'


n_pay = 0
for i in ids:
    d = _dir_of(i)
    src = id2srv.get(i) if d == 'C->S' else id2cli.get(i) if d == 'S->C' else None
    if src and payload_summary(f'{src[0]} ({src[1]})', 'reads'):
        n_pay += 1
out.append(f'| 項目 | 數量 |')
out.append(f'|---|---|')
out.append(f'| 所有 ID（聯集） | {len(ids)} |')
out.append(f'| 有官方名稱 | {n_name} |')
out.append(f'| 有官方 server handler | {n_srv} |')
out.append(f'| 有官方 client handler | {n_cli} |')
out.append(f'| 有 exe 分派 | {n_dec} |')
out.append(f'| 有 payload 表 | {n_pay} |')
out.append('')

out.append('## 2. 完整 ID 表')
out.append('')
out.append('`payload` 是**解析端**官方 handler 的 `Read` 欄位：')
out.append('C→S 取 server handler（server 解析請求）、S→C 取 client handler（client 解析回包）。')
out.append('（迴圈/條件展開；型別由 `structs2.json` 的 `types` 推斷。）')
out.append('`exe compose` 是 exe 端 `sub_C6E600(<id>, len, buf)` 的呼叫點。')
out.append('')
out.append('| ID | 官方名稱 | 方向 | server handler | client handler | exe 分派 | payload | exe compose |')
out.append('|---:|---|---|---|---|---|---|---|')
for i in sorted(ids):
    names = name_of.get(i, [])
    nm = ', '.join(sorted(names)) if names else (master.get(str(i), {}).get('server')
                                                or master.get(str(i), {}).get('client')
                                                or '—')
    m = master.get(str(i), {})
    dir_ = _dir_of(i)
    srv = id2srv.get(i)
    cli = id2cli.get(i)
    srv_s = f'`{srv[0]}`' if srv else ''
    cli_s = f'`{cli[0]}`' if cli else ''
    dec_s = '<br>'.join(f'`{d}`' for d in id2dec_full.get(i, id2dec.get(i, [])))
    # C->S: 官方 server handler 的 reads（server 端解析請求）
    # S->C: 官方 client handler 的 reads（client 端解析回包）
    src = srv if dir_ == 'C->S' else (cli if dir_ == 'S->C' else None)
    pay = payload_summary(f'{src[0]} ({src[1]})' if src else '', 'reads') if src else ''
    pay = pay.replace('|', '\\|')
    cs = compose.get(str(i), [])
    comp_s = '<br>'.join(f'`{c["addr"]}` ({c["length"]})' for c in cs[:3])
    out.append(f'| {i} | {nm} | {dir_} | {srv_s} | {cli_s} | {dec_s} | {pay} | {comp_s} |')
out.append('')

out.append('## 3. 缺口')
out.append('')
out.append('以下 ID 有 exe 分派但**無官方名稱**（官方版未定義，屬 TW 版特有或內部 ID）：')
out.append('')
for i in sorted(ids):
    if not name_of.get(i):
        dec_s = ', '.join(id2dec_full.get(i, []))
        if dec_s:
            out.append(f'- {i} — `{dec_s}`')
out.append('')

json.dump({'ids': sorted(ids)}, open(f'{TOOLS}/reference_ids.json', 'w'))
open('docs/packet_reference.md', 'w').write('\n'.join(out))
print('wrote docs/packet_reference.md :', len(ids), 'ids')
