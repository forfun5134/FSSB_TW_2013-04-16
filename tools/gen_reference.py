#!/usr/bin/env python3
"""Generate docs/packet_reference.md — the master packet index.

Cross-checks every packet ID found anywhere (official headers, exe dispatch,
master table) against the official server/client handlers and the extracted
payload tables (structs2.json).
"""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__))))
import packet_ids  # noqa: E402  (shared ID union, see tools/packet_ids.py)

ROOT = packet_ids.ROOT
TOOLS = packet_ids.TOOLS

# Full 11-dispatcher extraction: used for the exe-dispatch *column* only.
# The ID union comes from packet_ids.load() so this table and
# server_ts/src/ids.ts never drift apart.
_T = packet_ids.load()
master = _T['master']
name_of = _T['name_of']
id2srv = _T['id2srv']
id2cli = _T['id2cli']
id2srv_dead = _T['id2srv_dead']
id2cli_dead = _T['id2cli_dead']
id2dec = _T['id2dec']
id2dec_full = _T['id2dec_full']
ids = _T['ids']

structs = json.load(open(f'{TOOLS}/structs2.json'))
compose = json.load(open(f'{TOOLS}/compose_sites.json'))
try:
    gtypes = json.load(open(f'{TOOLS}/global_types.json'))
except Exception:
    gtypes = {}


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


# payload 一律取**解析端**的 reads（表格與統計都用這一個函式，兩者不會漂移）：
#   C→S / C→Host → server handler（伺服器解析請求）
#   S→C / Host→C / H2U / U2H → client handler（client 解析回包）
_PARSER = {'C->S': 'server', 'C->Host': 'server',
           'S->C': 'client', 'Host->C': 'client',
           'Host->UDP': 'client', 'UDP->Host': 'client'}


def payload_row(i):
    """The parsing-side handler's Read fields for id `i` ('' if none).

    Rule: C->S / C->Host are parsed by the server, S->C / Host->C / H2U / U2H
    by the client.  When an ID carries both a client and a server name
    (1004 = C2H_CHARACTER_PASSIN + S2C_USERCERT_RESULT) this picks the side
    that actually reads fields off the wire; falling back to either handler
    keeps IDs whose direction is unknown from losing their payload.
    """
    dir_ = _dir_of(i)
    side = _PARSER.get(dir_)
    srv, cli = id2srv.get(i), id2cli.get(i)
    src = srv if side == 'server' else cli if side == 'client' else None
    if src is None:
        src = srv or cli
    if not src:
        return ''
    return payload_summary(f'{src[0]} ({src[1]})', 'reads')


def generate():
    out = []
    out.append('# 封包總表（Packet Reference）')
    out.append('')
    out.append('本文件是 `FreeStyleU_DEVM.exe`（TW 2013-04-16）↔ 伺服器協議的**主索引**。')
    out.append('所有 ID 都由以下來源交叉確認：')
    out.append('')
    out.append('- 官方 server `GameServer/FSGameCommon.h`、client `GameEx/PacketDef.h` 的 `#define`')
    out.append('- 官方 handler：`official_handlers.json`（server/client，只含**生效**的 `case`；'
               '被官方註解掉的另存 `official_handlers_dead.json`，在本表標為「(停用)」）')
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
    n_pay = sum(1 for i in ids if payload_row(i))
    out.append(f'| 項目 | 數量 |')
    out.append(f'|---|---|')
    out.append(f'| 所有 ID（聯集） | {len(ids)} |')
    out.append(f'| 有官方名稱 | {n_name} |')
    n_srv_dead = sum(1 for i in ids if not id2srv.get(i) and id2srv_dead.get(i))
    n_cli_dead = sum(1 for i in ids if not id2cli.get(i) and id2cli_dead.get(i))
    out.append(f'| 有官方 server handler | {n_srv} |')
    out.append(f'| 有官方 client handler | {n_cli} |')
    out.append(f'| 僅有「停用」的 handler（官方註解掉 case） | server {n_srv_dead} / client {n_cli_dead} |')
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
    out.append('「(停用)」= 官方原始碼裡該 `case` 被 `//` 註解掉，handler 函式本體仍在。')
    out.append('TW exe 有可能仍送出該封包（例如 7010/7020 遊戲層事件），但官方伺服器版本不處理，')
    out.append('因此欄位只作參考、不算進上面的 handler 統計。')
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
        srv_s = f'`{srv[0]}`' if srv else (
            f'`{id2srv_dead[i][0]}` (停用)' if i in id2srv_dead else '')
        cli_s = f'`{cli[0]}`' if cli else (
            f'`{id2cli_dead[i][0]}` (停用)' if i in id2cli_dead else '')
        dec_s = '<br>'.join(f'`{d}`' for d in id2dec_full.get(i, id2dec.get(i, [])))
        pay = payload_row(i).replace('|', '\\|')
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


if __name__ == '__main__':
    generate()
