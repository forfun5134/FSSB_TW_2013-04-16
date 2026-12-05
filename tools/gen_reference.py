#!/usr/bin/env python3
"""Generate docs/packet_reference.md — the master packet index.

Cross-checks every packet ID found anywhere (official headers, exe dispatch,
master table) against the official server/client handlers and the extracted
payload tables (structs2.json).
"""
import glob
import json
import os
import re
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


# ------------------------------------------------------- handler body status
# A `case X: Process_Foo();` can be live while Process_Foo()'s own body is
# entirely commented out (e.g. 7061 Process_FSGGameExit, 8029
# Process_FSLClubTeamList).  Extract that set so the table can say so instead
# of printing "no payload" as if it were an empty payload.
_SRC_DIRS = ['/tmp/fssb/program/server/FSServer_Ver_0_8',
             '/tmp/fssb/program/client/Current/Source']
# incl. the `#ifdef`-indented definitions in CProcessPacket.cpp
_FUNC_RE = re.compile(r'^[\t ]*(?:void|int|bool|BOOL|HRESULT|C\w+\*)\s+\w+::(\w+)\s*\([^;{]*\)\s*\{', re.M)
# `*` alone on a line inside a /* */ comment still "counts" as code for the
# crude check below; treat a body made only of punctuation as empty too.
_EMPTY_BODY = re.compile(r'^[\s;{}*\-/]*$')


def _strip_comments(t):
    t = re.sub(r'/\*.*?\*/', '', t, flags=re.S)
    t = re.sub(r'//[^\n]*', '', t)
    return t


def _commented_bodies():
    """-> (all (file, func) pairs, those whose body is only comments)."""
    dead, allp = set(), set()
    if not os.path.isdir('/tmp/fssb'):
        return allp, dead
    for f in (glob.glob(_SRC_DIRS[0] + '/**/*.cpp', recursive=True)
              + glob.glob(_SRC_DIRS[1] + '/**/*.cpp', recursive=True)):
        raw = open(f, encoding='latin-1', errors='replace').read()
        for m in _FUNC_RE.finditer(raw):
            i, depth = m.end() - 1, 0
            for j in range(i, len(raw)):
                if raw[j] == '{':
                    depth += 1
                elif raw[j] == '}':
                    depth -= 1
                    if depth == 0:
                        break
            body = _strip_comments(raw[i + 1:j])
            allp.add((os.path.basename(f), m.group(1)))
            if _EMPTY_BODY.match(body):
                # key on (file, name): the same method name exists in several
                # classes (e.g. Process_MySkillList in two InterfaceLayer files)
                dead.add((os.path.basename(f), m.group(1)))
    return allp, dead


BODY_ALL, BODY_COMMENTED = _commented_bodies()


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
_PARSER = {'C->S': 'server', 'C->Host': 'server', 'C->UDP': 'server',
           'C->Center': 'server', 'Game->Rank': 'server',
           'S->C': 'client', 'Host->C': 'client',
           'Host->UDP': 'client', 'UDP->Host': 'client', 'UDP->C': 'client',
           'Center->C': 'client', 'Rank->Game': 'client'}


def _commented_defs():
    """`//#define C2H_... 1100` lines: names the headers themselves retired.

    `packet_ids.load_defs()` is anchored, so these never reach the union; they
    are counted here only so the reader knows the header carries dead aliases
    (1100 C2H_CHARACTER_CHARSTATE, 6701 C2H_PG_SCENEEND, 1000/1001/1002/1003
    C2H_CHARACTER_STATE/STARTPOS/STOPPOS/GONEXTSTATE).
    """
    out = {}
    for f in ('program/client/Current/Source/GameEx/PacketDef.h',
              'program/server/FSServer_Ver_0_8/GameServer/FSGameCommon.h'):
        try:
            txt = open(f'{packet_ids.FSSB}/{f}', encoding='latin-1').read()
        except OSError:
            continue
        for n, v in re.findall(r'(?m)^[ \t]*//[ \t]*#define\s+([A-Za-z0-9_]+)\s+(\d+)',
                               txt):
            if packet_ids.is_pkt(n):
                out[n] = int(v)
    return out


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
    fallback = [h for h in (srv, cli) if h]
    if src is None and fallback:
        src = fallback.pop(0)
    if not src:
        return ''
    r = payload_summary(f'{src[0]} ({src[1]})', 'reads')
    # A handler that is only reachable through an #ifdef the shipping build
    # does not define (see 6382/6385) may have no reads, so check the other
    # side before giving up.
    while not r and fallback:
        h = fallback.pop(0)
        r = payload_summary(f'{h[0]} ({h[1]})', 'reads')
    return r


def payload_note(i):
    """Marker for a handler whose body is entirely commented out.

    Two official `case`s can name the same method (InterfaceLayer_Skill and
    InterfaceLayer_MySkill both declare Process_MySkillList); the extraction
    keeps whichever file matched first, so only flag the ID when *no*
    same-named body anywhere in the tree is live.
    """
    if not BODY_COMMENTED:
        return ''
    for h in (id2srv.get(i), id2cli.get(i)):
        if not h:
            continue
        fn, fname = h[0], h[1]
        if (fname, fn) in BODY_COMMENTED:
            live = any(n == fn and (f, n) not in BODY_COMMENTED
                       for f, n in BODY_ALL)
            if not live:
                return ' (handler body 停用)'
    return ''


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
    out.append(f'| 官方 header 裡被 `//` 註解掉的 `#define`（舊名，未計入聯集） | '
               f'{len(_commented_defs())} 個 |')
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
    out.append('payload 欄的「(handler body 停用)」= `case` 仍生效，但該 handler 的函式本體整段被 `/* */` 包住；'
               '伺服器收到後什麼都不做（例如 7061、8029）。')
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
        pay = (payload_row(i) or '') + payload_note(i)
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


if __name__ == '__main__':
    generate()
