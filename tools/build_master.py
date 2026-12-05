#!/usr/bin/env python3
"""Build master packet table: ID -> names -> official handler -> decompiled handler.

NOTE: the handler / dispatch columns here are recomputed with their own inline
`case <NAME>:` regexes and are NOT comment-aware, so a commented-out case still
shows up as a handler.  `tools/packet_ids.py` + `tools/gen_reference.py` /
`gen_host_doc.py` / `gen_ts_ids.py` are the authoritative consumers and use
`official_handlers.json` instead.  This table is kept for `master_table.json`
(ID -> name -> direction) and for `tools/gen_docs.py`.
"""
import re, json, os, glob, sys

ROOT = "/tmp/fssb"
SRVPKT = os.path.join(ROOT, "program/server/FSServer_Ver_0_8/GameServer/FSGameCommon.h")
CLIPKT = os.path.join(ROOT, "program/client/Current/Source/GameEx/PacketDef.h")

def load_defs(path):
    """`#define NAME <int>` at the start of a line.

    The pattern must be anchored: the headers deliberately keep the old names
    as `//#define C2H_CHARACTER_CHARSTATE 1100` next to the live ones, and a
    loose `#define` regex picks those up -- which made 1100 and 6701 look like
    live packet names when the TW/official client has them commented out.
    """
    s = open(path, encoding='latin-1').read()
    d = {}
    for n, v in re.findall(r'(?m)^[ \t]*#define\s+([A-Za-z0-9_]+)\s+(\d+)', s):
        if re.match(r'^(C2S|S2C|C2H|H2C|C2U|U2C|H2U|U2H|S2G|G2S|S2W|W2S|C2G|G2C|G2R|R2G)_', n):
            d[int(v)] = n
    return d

srv = load_defs(SRVPKT)
cli = load_defs(CLIPKT)

def direction(name):
    p = re.match(r'^(C2S|S2C|C2H|H2C|C2U|U2C|H2U|U2H|S2G|G2S|S2W|W2S|C2G|G2C|G2R|R2G)_', name).group(1)
    return {'C2S':'C->S','S2C':'S->C','C2H':'C->Host','H2C':'Host->C','C2U':'C->UDP','U2C':'UDP->C',
            'H2U':'Host->UDP','U2H':'UDP->Host','S2G':'S->Center','G2S':'Center->S','S2W':'S->Web',
            'W2S':'Web->S','C2G':'C->Center','G2C':'Center->C',
            'G2R':'Game->Rank','R2G':'Rank->Game'}[p]

master = {}
for i, n in srv.items():
    master.setdefault(i, {})['server'] = n; master[i]['dir'] = direction(n)
for i, n in cli.items():
    master.setdefault(i, {})['client'] = n; master[i].setdefault('dir', direction(n))

# ---- official handlers (shared, comment-aware) ----------------------------
# Do NOT re-scan the sources here: extract_official_handlers.py already does it
# with the comments stripped (*and* keeps the commented-out cases separately).
# A second, loose `case` regex in this file is what made 10002-10006 and 7004
# look like they had live server handlers when the case was inside /* */.
sys.path.insert(0, 'tools')
import packet_ids  # noqa: E402

_T = packet_ids.load()
official, official_dead = _T['official'], _T['official_dead']


def handler_of(name, table):
    for n in name:
        h = table.get(n)
        if h:
            return h          # (file, func) as stored in official_handlers.json
    return None


# ---- decompiled handler mapping ----
disp = json.load(open('tools/dispatch_map.json'))
dec = {}
for fn, cases in disp.items():
    for cid, v in cases.items():
        if int(cid) < 0: continue
        hs = v.get('handlers') or []
        dec.setdefault(int(cid), []).append({'dispatcher': fn, 'handler': hs[0] if hs else None,
                                            'via': v.get('via')})

out = {}
for i, v in master.items():
    rec = dict(v)
    nm = v.get('client') or v.get('server')
    nm2 = v.get('server') or v.get('client')
    names = [x for x in (nm, nm2) if x]
    ch = handler_of(names, official['client'])
    sh = handler_of(names, official['server'])
    chd = handler_of(names, official_dead['client'])
    shd = handler_of(names, official_dead['server'])
    rec['cli_handler'] = f"{ch[1]} ({ch[0]})" if ch else None
    rec['srv_handler'] = f"{sh[1]} ({sh[0]})" if sh else None
    # 官方把 case 註解掉的 handler：函式仍在，只是沒接上 dispatch
    rec['cli_dead'] = f"{chd[1]} ({chd[0]})" if not ch and chd else None
    rec['srv_dead'] = f"{shd[1]} ({shd[0]})" if not sh and shd else None
    rec['dec'] = dec.get(i)
    out[str(i)] = rec

json.dump(out, open('tools/master_table.json','w'), indent=1)
print("ids:", len(out),
      "cli_handler:", sum(1 for v in out.values() if v['cli_handler']),
      "srv_handler:", sum(1 for v in out.values() if v['srv_handler']),
      "dec:", sum(1 for v in out.values() if v['dec']))
