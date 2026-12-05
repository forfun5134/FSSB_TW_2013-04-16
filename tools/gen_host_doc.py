#!/usr/bin/env python3
"""Generate docs/host_layer.md — per-field cross-check for the host-authority
(10xxx/11xx/12xx/65xx/66xx/67xx) and social (63xx/64xx) packet ranges.

Sources: official client/server handlers (official_handlers.json + structs2.json)
and the exe dispatch tables.  Regenerate after either table changes.
"""
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(ROOT)
TOOLS = os.path.join(ROOT, 'tools')
sys.path.insert(0, TOOLS)
import packet_ids  # noqa: E402  (shared ID union / handler tables)
import server_sends  # noqa: E402  (comment-aware CPacketComposer scan)

FSSB = packet_ids.FSSB

_T = packet_ids.load()
official = _T['official']
structs = json.load(open(f'{TOOLS}/structs2.json'))
id2srv = _T['id2srv']
id2cli = _T['id2cli']
id2srv_dead = _T['id2srv_dead']
id2cli_dead = _T['id2cli_dead']
# 名稱 -> ID：主表（PacketDef.h / FSGameCommon.h / Nexus 32xxx）＋ LoginServer
# 的別名。後者含 8036/8040 這種同號不同名的登入伺服器命名，只做顯示用。
defs = dict(_T['core_defs'])      # PacketDef.h + FSGameCommon.h only
defs.update(_T['extra_defs'])     # + LoginServer aliases (8036/8040, ...)
# dispatch_map_full.json is the superset extraction (every verified packet
# dispatcher); fall back to the original two-dispatcher map if it is absent.
disp_path = f'{TOOLS}/dispatch_map_full.json'
if not os.path.exists(disp_path):
    disp_path = f'{TOOLS}/dispatch_map.json'
dispatch = json.load(open(disp_path))


def scan_server_sends():
    """IDs the official server composes, with the Add() fields of each site.

    Delegates to `tools/server_sends.py`, which re-tests every call site
    against a comment-blanked copy of the source.  The earlier in-place regex
    scanned the raw text and therefore counted sites the JCE source had
    commented out -- eleven names (7007 S2C_TURN_START_EVENT_REQ and 7041
    S2C_QUARTER_END_EVENT_REQ among them) sat in this appendix as if the
    shipped server sent them.
    """
    sends = {}
    for name, sites in server_sends.scan().items():
        live = [s for s in sites if not s['dead']]
        if live:
            sends[name] = [(s['file'], s['adds']) for s in live]
    return sends


# (file, handler) — the order `payload_of()` and the table expect.
srv_by_id = {i: (f, fn) for i, (fn, f) in id2srv.items()}
cli_by_id = {i: (f, fn) for i, (fn, f) in id2cli.items()}
name2id = {}
for n, i in defs.items():
    name2id.setdefault(i, []).append(n)

def dec_of(i):
    out = []
    for disp, cases in dispatch.items():
        for k, v in cases.items():
            try:
                kk = int(k)
            except (TypeError, ValueError):
                continue
            if kk == i:
                h = v.get('handlers') or []
                if v.get('goto'):
                    h = h + [f"goto:{v['goto']}"]
                out.append(f'`{disp}:{",".join(h)}`')
    return '; '.join(out)


def payload_of(h, both=False):
    """`(file, handler)` -> field list, exactly as the old inline loop did.

    Several entries can share a (file, handler) pair; the last one wins, which
    is what the hand-written table was built on.  `both` falls back from
    `reads` to `adds` (client handlers, which Add their out-params).
    """
    e = structs.get(h[1])
    if not e:
        return ''
    reads = ''
    for x in e:
        if x.get('file') != h[0]:
            continue
        reads = ', '.join(x.get('reads') or [])
        if both and not reads:
            reads = ', '.join(x.get('adds') or [])
    return reads


def row(i):
    names = sorted(name2id.get(i, []))
    name = ', '.join(names) or '—'
    handler = ''
    reads = ''
    # 以 ID 查表（不是名字）：同一 ID 可同時是 client 的動作與 server 的回包
    # （例 1004 = C2H_CHARACTER_PASSIN + S2C_USERCERT_RESULT），用名字查會
    # 隨 headers 的命名順序跳來跳去。
    cli = cli_by_id.get(i)
    if cli:
        handler = f'`{cli[1]}` ({cli[0]})'
        reads = payload_of(cli, both=True)
    if not reads:
        srv = srv_by_id.get(i)
        if srv:
            handler = f'`{srv[1]}` ({srv[0]}) [server]'
            reads = payload_of(srv)
    if not handler:
        d = id2cli_dead.get(i) or id2srv_dead.get(i)   # (handler, file)
        if d:
            handler = f'`{d[0]}` ({d[1]}) (停用)'
            # 函式本體仍在原始碼裡，欄位可抽；但官方分派器已停用，
            # 不代表 TW exe 一定照這個格式送，故只作參考。
            reads = payload_of((d[1], d[0]), both=True)
    return f'| {i} | {name} | {handler} | {reads} | {dec_of(i)} |'


SECTIONS = [
    ('1. 角色動作（1000–1035，C2H/H2C）', 1000, 1036,
     'Host 權威的角色動作。官方 client handler 的 `Read` 序列即 payload。'
     '注意 1003/1004/1013/1014/1023/1024 與認證 ID 共用（方向不同）。'),
    ('2. 球場狀態／使用者（1101–1201，C2H/H2C）', 1100, 1202,
     '6017 之前由 host 廣播的使用者/球狀態。'),
    ('3. AI（6500–6501，H2C）', 6500, 6502, 'AI 角色的事件通知。'),
    ('4. 場景／違例（6600–6706，C2H/H2C）', 6600, 6707,
     'PlayGround（PG）場景流程：開始、得分、違例、角色資訊。'),
    ('5. 社群（6300–6342，好友/信件/禮物）', 6300, 6343, '服务器權威的社群通知。'),
    ('6. 俱樂部（6411–6494）', 6411, 6495, '俱樂部會員/公告/球衣/隊標。'),
    ('7. 遊戲層（7001–7110）', 7001, 7111,
     '詳細語意在 [game_layer.md](game_layer.md)；此表列官方 handler 與 exe 分派。'
     '7001/7005/7007/7009/7011/7017/7021/7023/7025/7037/7039/7043/7045/7054/'
     '7066/7068 官方查無 send site（dead ID）。'),
    ('8. 頻道／大廳／房間／道具／技能（6001–6205）', 6001, 6206,
     '逐欄詳情在 [login_flow.md](login_flow.md)、[lobby_room.md](lobby_room.md)、'
     '[room_layer.md](room_layer.md)；此表為官方 handler 與 exe 分派的快速索引。'),
    ('9. 大廳／聊天（3001–5202）', 3001, 5203,
     '3xxx 為大廳、4xxx 為房間控制、5xxx 為聊天/公告。'
     '逐欄詳情在 [lobby_room.md](lobby_room.md) 與 [room_layer.md](room_layer.md)。'),
]

OUT = os.environ.get('HOST_DOC_OUT', 'docs/host_layer.md')
out = []
out.append('# 主機層與社群層逐欄對照（Host / Social）')
out.append('')
out.append('本文件把 `1000–1035`、`1101–1201`、`6300–6494`、`6500–6706` 等**非主流程**')
out.append('封包逐欄與官方 JCE source 交叉核查。主索引在')
out.append('[packet_reference.md](packet_reference.md)，語意說明在')
out.append('[packet_semantics.md](packet_semantics.md)。')
out.append('')
out.append('- `官方 handler`：官方 client（或 server）端的解析函式；`(停用)` = 該 `case` 被官方')
out.append('  原始碼 `//` 註解掉，函式本體仍在。payload 欄位仍取自該函式，但只作參考。')
out.append('- `payload`：該函式 `Read`/`Add` 的欄位序列（廻圈以 `[]` 表示）。')
out.append('- `exe 分派`：`FreeStyleU_DEVM.exe` 對該 ID 的處理位址（`LABEL_133` = 丟棄）。')
out.append('  涵蓋所有已驗證的 exe 封包分派器（`dispatch_map_full.json`：`0xa4be60`、')
out.append('  `0xa60cd0`、`0x6f4690`、`0x642ec0`、`0xa28430`、`0x80d250`、`0x5eb290`、')
out.append('  `0x5ece70`、`0x856660`、`0x75c0f0`）；同一 ID 多層各自處理時會列出多筆。')
out.append('')
out.append('> **慣例**：表格為**官方 source**的欄位；凡官方與 TW exe 不同版時，')
out.append('> 以 exe 的 compose/decomposer 為準（見 [packet_semantics.md](packet_semantics.md) §0）。')
out.append('')

# ---- appendix: what the official server actually sends --------------------
srv_sends = scan_server_sends()
srv_ids = {defs[n] for n in srv_sends if n in defs}
srv_only_s2c = sorted(
    (i, n) for n, i in defs.items()
    if n.startswith('S2C') and i not in srv_ids
)

out.append('## 附錄 A. 官方 server 實際送出的封包')
out.append('')
_tot = server_sends.totals()
out.append(f'以**未被註解**的 `CPacketComposer X(...)` 為準，官方 server 實送 '
           f'**{len(srv_ids)}** 個 ID（含 S2C 與 C2H/H2C 類）。`C2H/H2C` 屬 host(P2P) '
           f'路徑，由 client 端送出，不在遊戲伺服器 TCP 上。')
out.append('')
out.append('')
out.append('> **本節在 2026-12 修訂**：舊版本用純文字 regex 掃 `*.cpp`，'
           '把**被 `/* */`、`//` 註解掉**的 `CPacketComposer` 呼叫也算成實送，'
           '於是 7007 `S2C_TURN_START_EVENT_REQ`、7041 `S2C_QUARTER_END_EVENT_REQ`、'
           '6037 `S2C_CONNECT_HOST_REQ` 等**官方原始碼已停用**的封包被列進 A.1。'
           '現在改由 `tools/server_sends.py` 逐位元組比對「去掉註解後的字元」'
           '（`strip_comments(preserve_len=True)`），只把真正會執行的呼叫列入 A.1；'
           '整段被註解掉的另外列在 A.3。')
out.append('')
out.append('### A.1 官方 server 送出清單')
out.append('')
out.append('| ID | 官方名稱 | 官方送出點（檔名：Add 欄位） |')
out.append('|---|---|---|')
for i in sorted(srv_ids):
    for n in sorted(n for n, v in defs.items() if v == i):
        sites = srv_sends.get(n, [])
        desc = '；'.join(
            f'`{f}`: ' + ', '.join(a.strip() for a in adds) for f, adds in sites
        )
        out.append(f'| {i} | `{n}` | {desc[:300]} |')
out.append('')
out.append('### A.2 官方 header 有 `S2C_*` 但官方 server 無送出點'
           f'（{len(srv_only_s2c)} 個，保留/停用）')
out.append('')
for i, n in srv_only_s2c:
    out.append(f'- {i} `{n}`')
out.append('')
out.append('### A.3 只出現在**被註解掉**的 `CPacketComposer` 呼叫（'
           f'{_tot["dead_only_names"]} 個，官方 server 實務上不會送）')
out.append('')
out.append('| 名稱 | ID | 註解掉的呼叫點 |')
out.append('|---|---:|---|')
_all = server_sends.scan()
for n in _tot['dead_only']:
    pid = defs.get(n)
    sites = '；'.join(f'`{s["file"]}:{s["line"]}`' for s in _all[n])
    out.append(f'| `{n}` | {pid if pid else "（header 未定義）"} | {sites} |')
out.append('')
out.append('`S2C_EXIT_READY_TEAM_RES` 與 `S2C_R_USER_INFO` 連 `#define` 都沒有：'
           '前者是官方 source 的殘留筆誤（`CTeamProcessPacket.cpp:1076/1126`），'
           '後者用的是 `Nexus/NexusCommon.h:197` 的 4008，但同一份 header 也和 '
           '1xxx–5xxx 的遊戲封包嚴重撞號，所以兩者都不進聯集（見 '
           '[gaps.md](gaps.md)）。')
out.append('')

for title, lo, hi, note in SECTIONS:
    out.append(f'## {title}')
    out.append('')
    out.append(note)
    out.append('')
    out.append('| ID | 官方名稱 | 官方 handler | payload | exe 分派 |')
    out.append('|---:|---|---|---|---|')
    for i in range(lo, hi):
        # 只靠官方 header 的名稱決定要不要列（不再參考 master_table.json：
        # 那份表用寬鬆 regex，會把 `//#define C2H_CHARACTER_CHARSTATE 1100`
        # 這種已註解掉的舊名也收進來，害表格多出三列已停用的 ID）。
        if not name2id.get(i) or i not in _T['ids']:
            # `1100`/`6701`/`7068` 只在 header 的**註解掉的** `#define` 裡
            # （`//#define C2H_CHARACTER_CHARSTATE 1100`），extract 已把它們排除
            # 在聯集之外；這裡必須跟著排除，否則文件會列出幽靈 ID。
            continue
        out.append(row(i))
    out.append('')

if __name__ == '__main__':
    open(OUT, 'w').write('\n'.join(out))
    print('wrote docs/host_layer.md')
