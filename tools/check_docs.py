#!/usr/bin/env python3
"""Consistency check for the docs.

The generated tables (packet_reference.md, host_layer.md, ids.ts) can be
regenerated, but the prose in packet_semantics.md, login_flow.md,
room_layer.md, lobby_room.md, game_layer.md, protocol_overview.md,
id_conflicts.md and docs/README.md is written by hand.  Every one of them names
packet IDs and quotes counts, and both drift silently.

Checked against tools/packet_ids.py (the single source of truth):

  1. `NAME (1234)` and `| 1234 | NAME |` mentions -- the ID must exist and the
     name must be one of its official aliases (disabled / LoginServer too).
  2. quoted totals (`**707**`, `707 ID`, `707 個封包 ID 表`, ...).
  3. intra-doc links (`[x](y.md#anchor)`) -- file and heading anchor.
  4. markdown tables -- every row must have the header's cell count.

Exit code is non-zero when anything fails.

Usage: python3 tools/check_docs.py [-v]
"""
import os
import re
import sys
import traceback

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import packet_ids  # noqa: E402
import gen_reference  # noqa: E402  (payload_row = the one payload rule)

DOCS = os.path.join(packet_ids.ROOT, 'docs')

# Prose docs whose ID/name mentions must agree with the union.  The generated
# ones (packet_reference / host_layer / packets_*) are checked by their own
# generators plus the counts check below.
PROSE = ['README.md', 'packet_semantics.md', 'login_flow.md', 'room_layer.md',
         'lobby_room.md', 'game_layer.md', 'protocol_overview.md',
         'id_conflicts.md', 'gaps.md']

# Struct/enum names quoted from the *other* protocol layers, not packet IDs.
IGNORE_NAMES = {'SG2S_CHANGE_MEMBERID_INFO', 'SG2S_USER_DB_INFO_REQ',
                'SG2S_USER_SAVEDB', 'SG2S_CHANGE_USERID_INFO'}

NAME_RE = re.compile(r'\b([A-Z][A-Z0-9]*2[A-Z][A-Z0-9_]*_[A-Z0-9_]+)\b')
PAIR_RE = re.compile(r'([A-Z][A-Z0-9]*2[A-Z][A-Z0-9_]*_[A-Z0-9_]+)\s*\((\d{1,5})\)')
LINK_RE = re.compile(r'\[[^\]]*\]\(([^)\s]+)\)')


# 這些數字由 tools/server_sends.py 算出來，寫在 host_layer.md 的附錄 A。
# 它們最容易隨著「發現某段原始碼其實被註解掉」而變動，所以在這裡釘住。
_HOST_LAYER = os.path.join(DOCS, 'host_layer.md')


def check_server_sends():
    """host_layer.md 附錄 A 的「實送 ID 數」與「只有註解掉」清單必須同步。"""
    import server_sends

    sends = server_sends.scan()
    tot = server_sends.totals(sends)
    # 只跟官方 header 對名字，不 import gen_host_doc（那支在 import 時會把
    # host_layer.md 整個重新產生一遍，檢查器不該有副作用）。
    defs = dict(packet_ids.load()['core_defs'])
    defs.update(packet_ids.load()['extra_defs'])
    live_ids = {defs[n] for n in server_sends.live_names(sends) if n in defs}
    try:
        text = open(_HOST_LAYER, encoding='utf-8').read()
    except OSError:
        return []
    errs = []
    m = re.search(r'官方 server 實送 \*\*(\d+)\*\* 個 ID', text)
    if not m:
        errs.append('host_layer.md: 找不到「官方 server 實送 **N** 個 ID」')
    elif int(m.group(1)) != len(live_ids):
        errs.append(f'host_layer.md: 宣稱實送 {m.group(1)} 個 ID，'
                    f'server_sends 算出 {len(live_ids)}')
    m = re.search(r'只出現在\*\*被註解掉\*\*的 `CPacketComposer` 呼叫（(\d+) 個', text)
    if not m:
        errs.append('host_layer.md: 找不到 A.3 的「（N 個」標題數字')
    elif int(m.group(1)) != tot['dead_only_names']:
        errs.append(f'host_layer.md: A.3 宣稱 {m.group(1)} 個，'
                    f'server_sends 算出 {tot["dead_only_names"]}')
    for n in tot['dead_only']:
        if f'| `{n}` |' not in text:
            errs.append(f'host_layer.md: A.3 缺少 dead-only 名稱 {n}')
    return errs


def anchors_of(path):
    """GitHub-ish anchors for the headings of a markdown file."""
    out = set()
    for line in open(path, encoding='utf-8'):
        m = re.match(r'^(#{1,6})\s+(.*?)\s*$', line)
        if not m:
            continue
        text = re.sub(r'`([^`]*)`', r'\1', m.group(2))
        text = re.sub(r'\[([^\]]*)\]\([^)]*\)', r'\1', text).lower()
        text = re.sub(r'[^\w\u4e00-\u9fff\- ]', '', text)
        out.add(text.strip().replace(' ', '-'))
    return out


def check_crypto_vectors():
    """The coder test vectors must still describe the exe's wire format.

    `server_ts/test/vectors.json` holds the bytes the *exe* produces for a
    known handshake (`sub_C78BA0`, `hs` = the plaintext handshake payload).
    `server/coder.py` implements the same thing; if it no longer reproduces
    those bytes, the protocol description is wrong, not the test.
    """
    vec_path = os.path.join(packet_ids.ROOT, 'server_ts', 'test', 'vectors.json')
    if not os.path.exists(vec_path):
        return ['check_crypto_vectors: missing %s' % vec_path]
    sys.path.insert(0, os.path.join(packet_ids.ROOT, 'server'))
    try:
        import coder  # noqa: E402
    except Exception as exc:                       # pragma: no cover
        return ['check_crypto_vectors: cannot import server/coder.py (%s)' % exc]
    import json
    v = json.loads(open(vec_path, encoding='utf-8').read())
    # vectors.json 的每一筆都對應 coder.test.ts 裡的一個 (pid, payload)：
    #   cs  = encode_cs(1003, range(80)),          sc  = encode_sc(6007, range(80))
    #   cs2 = encode_cs(7014, range(100), deadbeef/01020304),
    #   sc2 = encode_sc(3002, range(53), 同一組 key)
    # 這些是 exe 產生的位元組，Python 與 TS 兩個實作都必須一致。
    run = bytes(range(80))
    run2 = bytes(range(100))
    k2 = (0xdeadbeef, 0x01020304)
    cases = [
        ('cs', 1003, run, 'cs', (v['skey'], v['ckey'])),
        ('sc', 6007, run, 'sc', (v['skey'], v['ckey'])),
        ('cs2', 7014, run2, 'cs', k2),
        ('sc2', 3002, bytes(range(53)), 'sc', k2),
    ]
    out = []
    for name, pid, payload, fn, keys in cases:
        c = coder.Coder(*keys)
        got = getattr(c, 'encode_' + fn)(pid, payload)
        if got.hex() != v[name]:
            out.append('check_crypto_vectors: %s (id %d) differs from the exe '
                       'vector' % (name, pid))
    # 反向：server 端必須把 cs 的位元組還原成同一個 (pid, payload)
    d = coder.Coder(v['skey'], v['ckey'])
    pid, body = d.decode_cs(bytes.fromhex(v['cs']))
    if pid != 1003 or body != run:
        out.append('check_crypto_vectors: c->s does not round-trip (pid=%r)' % pid)
    return out


def main():
    debug = '-x' in sys.argv
    verbose = '-v' in sys.argv
    T = packet_ids.load()
    name_of, ids = T['name_of'], T['ids']

    dead_names = set()
    for side in ('server', 'client'):
        dead_names.update(T['official_dead'].get(side, {}))

    def name_ok(i, n):
        # The TW exe's own P2P packets (32109/32112-32117) are in the union but
        # have no official name -- Nexus stops at 32110.  packet_semantics.md §15
        # marks such names as 推定, so a C2S_/S2C_ *presumptive* name is fine
        # when the ID genuinely has no name at all.
        if i not in ids or not name_of.get(i):
            return n.startswith('C2S_') or n.startswith('S2C_')
        return n in name_of.get(i, []) or n in dead_names or n in T['extra_defs']

    def names_in(i):
        """Accepted aliases: live + disabled + LoginServer-only."""
        # dead_names is a *set of names* across all sides, so it has to be
        # added per-name, not wholesale; same for the LoginServer aliases
        # (only the ones that resolve to this ID).
        out = set(name_of.get(i, []))
        out |= {n for n in dead_names if T.get('_dead_ids', {}).get(n) == i}
        out |= {n for n, j in T['extra_defs'].items() if j == i}
        return out

    errors = []

    # --------------------------------------------------------- 1. ID/names
    for doc in PROSE:
        path = os.path.join(DOCS, doc)
        if not os.path.exists(path):
            errors.append('%s: missing file' % doc)
            continue
        for ln, line in enumerate(open(path, encoding='utf-8'), 1):
            for m in PAIR_RE.finditer(line):
                name, i = m.group(1), int(m.group(2))
                if name in IGNORE_NAMES:
                    continue
                if i not in ids:
                    errors.append('%s:%d: %s (%d) -- ID not in the union'
                                  % (doc, ln, name, i))
                elif not name_ok(i, name):
                    errors.append('%s:%d: %s (%d) -- %d is actually %s'
                                  % (doc, ln, name, i, i, sorted(names_in(i))))
            # id_conflicts.md（跨協議層對照）與 gaps.md（排除清單）的表格刻意
            # 記錄「不在聯集」的 ID，名字本來就不會出現在主表裡，跳過。
            if not line.startswith('|') or doc in ('id_conflicts.md', 'gaps.md'):
                continue
            cells = [c.strip() for c in line.strip().strip('|').split('|')]
            if not cells or not re.fullmatch(r'`?\d{1,5}`?', cells[0]):
                continue
            i = int(cells[0].strip('`'))
            if i not in ids:
                # 表格第一欄是數字、第二欄不是封包名的話（位移表、版本表、
                # 長度表）就不當 ID 表處理。
                if not any(NAME_RE.fullmatch(c.strip('`')) for c in cells[1:2]):
                    continue
            for c in cells[1:]:
                for n in NAME_RE.findall(c):
                    if n in IGNORE_NAMES or name_ok(i, n):
                        continue
                    errors.append('%s:%d: table row %d names %s -- %d is %s'
                                  % (doc, ln, i, n, i,
                                     ('%d names: %s' % (len(names_in(i)),
                                      ', '.join(sorted(names_in(i))[:6])))))

    # ------------------------------------------- 1b. 產生的表格也不准出現幽靈 ID
    # 上面只掃 PROSE；packet_reference.md / host_layer.md 由產生器寫出，一樣
    # 可能因為 master_table.json 的寬鬆 regex 冒出「header 已註解但仍列在
    # 表中」的 ID（1100/6701/7068 就是這樣進來的）。這裡對所有 md 檢查：
    # 表格第一欄是 ID、第二欄是封包名 -> 該 ID 必須在聯集裡。
    # 少數文件刻意記錄「已被排除的幽靈 ID」（id_conflicts.md 的跨層對照、
    # gaps.md §8 的排除清單、protocol_overview 的版本差異表），這些號本來就
    # 不在聯集裡。
    GHOST_OK = ('id_conflicts.md', 'gaps.md')
    for doc in sorted(os.listdir(DOCS)):
        if not doc.endswith('.md') or doc in GHOST_OK:
            continue
        for ln, line in enumerate(open(os.path.join(DOCS, doc),
                                       encoding='utf-8'), 1):
            if not line.startswith('|'):
                continue
            cells = [c.strip() for c in line.strip().strip('|').split('|')]
            if len(cells) < 2 or not re.fullmatch(r'`?\d{1,5}`?', cells[0]):
                continue
            if not NAME_RE.fullmatch(cells[1].strip('`')):
                continue
            i = int(cells[0].strip('`'))
            if i not in ids:
                errors.append('%s:%d: table row %d (%s) -- ID not in the union'
                              % (doc, ln, i, cells[1].strip('`')))

    # ------------------------------------------------------------ 2. counts
    expect = {
        'ids': len(ids),
        'named': sum(1 for i in ids if name_of.get(i)),
        'srv': sum(1 for i in ids if T['id2srv'].get(i)),
        'cli': sum(1 for i in ids if T['id2cli'].get(i)),
        # 「payload 表」的定義必須和 packet_reference.md §1 一致：
        # 解析端 handler 有 Read 欄位（gen_reference.payload_row 非空）。
        'payload': sum(1 for i in ids if gen_reference.payload_row(i)),
        'c2s': sum(1 for i in ids if T['master'].get(str(i), {}).get('dir') == 'C->S'),
        's2c': sum(1 for i in ids if T['master'].get(str(i), {}).get('dir') == 'S->C'),
        # gen_docs.py 只拿得到 master_table.json 有的 ID（410 個），
        # 「other」= 有 dir 欄但不是 C->S / S->C。
        'other': sum(1 for i in ids
                     if T['master'].get(str(i), {}).get('dir')
                     and T['master'][str(i)]['dir'] not in ('C->S', 'S->C')),
        'srv_dead': sum(1 for i in ids
                        if not T['id2srv'].get(i) and T['id2srv_dead'].get(i)),
        'cli_dead': sum(1 for i in ids
                        if not T['id2cli'].get(i) and T['id2cli_dead'].get(i)),
    }
    count_checks = [
        (r'封包 ID 總數: \*\*(\d+)\*\*', 'ids'),
        (r'(\d+) ID 主索引', 'ids'),
        (r'packet_reference\.md \((\d+) ID\)', 'ids'),
        (r'(\d+) 個封包 ID 表', 'ids'),
        (r'官方名稱 (\d+)、', 'named'),
        (r'server handler (\d+)、', 'srv'),
        (r'client handler (\d+)、', 'cli'),
        (r'payload (\d+)）', 'payload'),
        (r'另有 server (\d+) / client (\d+) 個 ID', ('srv_dead', 'cli_dead')),
        (r'c2s (\d+) \+ s2c (\d+) \+ other (\d+)', ('c2s', 's2c', 'other')),
    ]
    for doc in ('README.md', '../server_ts/README.md'):
        path = os.path.join(DOCS, doc)
        if not os.path.exists(path):
            continue
        text = open(path, encoding='utf-8').read()
        for pat, key in count_checks:
            keys = key if isinstance(key, tuple) else (key,)
            for m in re.finditer(pat, text):
                for g, k in enumerate(keys, 1):
                    if int(m.group(g)) != expect[k]:
                        errors.append('%s: %r says %s for %s, actual %d'
                                      % (doc, m.group(0), m.group(g), k,
                                         expect[k]))
    ref = os.path.join(DOCS, 'packet_reference.md')
    if os.path.exists(ref):
        want = {'所有 ID（聯集）': expect['ids'],
                '有官方名稱': expect['named'],
                '有官方 server handler': expect['srv'],
                '有官方 client handler': expect['cli']}
        for line in open(ref, encoding='utf-8'):
            m = re.match(r'\| ([^|]+) \| (\d+) \|', line)
            if m and m.group(1) in want and int(m.group(2)) != want[m.group(1)]:
                errors.append('packet_reference.md: %s = %s, actual %d'
                              % (m.group(1), m.group(2), want[m.group(1)]))

    # ------------------------------------------------------------- 3. links
    cache = {}
    for doc in sorted(os.listdir(DOCS)):
        if not doc.endswith('.md'):
            continue
        path = os.path.join(DOCS, doc)
        in_fence = False
        for ln, line in enumerate(open(path, encoding='utf-8'), 1):
            # fenced code blocks contain things like `iFeature[i](int)` and
            # `iParam[5](20)`, which the markdown link regex would otherwise
            # read as links -> skip them.
            if line.lstrip().startswith('```'):
                in_fence = not in_fence
                continue
            if in_fence:
                continue
            for target in LINK_RE.findall(line):
                if target.startswith(('http://', 'https://', 'mailto:')):
                    continue
                file_part, _, anchor = target.partition('#')
                tgt = (os.path.normpath(os.path.join(DOCS, file_part))
                       if file_part else path)
                if not os.path.exists(tgt):
                    errors.append('%s:%d: broken link -> %s' % (doc, ln, target))
                    continue
                if anchor and tgt.endswith('.md'):
                    if tgt not in cache:
                        cache[tgt] = anchors_of(tgt)
                    if anchor not in cache[tgt]:
                        errors.append('%s:%d: missing anchor -> %s'
                                      % (doc, ln, target))

    # ------------------------------------------------------------ 4. tables
    for doc in sorted(os.listdir(DOCS)):
        if not doc.endswith('.md'):
            continue
        expect_cells = None
        for ln, line in enumerate(open(os.path.join(DOCS, doc),
                                       encoding='utf-8'), 1):
            s = line.rstrip('\n')
            if s.startswith('|'):
                n = len(s.strip().strip('|').split('|'))
                if expect_cells is None:
                    expect_cells = n
                elif n != expect_cells:
                    errors.append('%s:%d: table row has %d cells, header has %d'
                                  % (doc, ln, n, expect_cells))
            else:
                expect_cells = None

    for fn in (check_crypto_vectors, check_server_sends):
        try:
            errors += fn()
        except Exception:
            if debug:
                traceback.print_exc()
            errors.append('%s: crashed (%s)' % (fn.__name__, sys.exc_info()[1]))

    if errors:
        for e in errors:
            print(e)
        print('\n%d problem(s)' % len(errors))
        return 1
    print('OK -- %d ids: names, counts, links and table rows all agree'
          % expect['ids'])
    if verbose:
        print('counts:', expect)
    return 0


if __name__ == '__main__':
    sys.exit(main())
