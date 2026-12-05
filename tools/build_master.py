#!/usr/bin/env python3
"""Build master packet table: ID -> names -> official handler -> decompiled handler.

NOTE: the handler / dispatch columns here are recomputed with their own inline
`case <NAME>:` regexes and are NOT comment-aware, so a commented-out case still
shows up as a handler.  `tools/packet_ids.py` + `tools/gen_reference.py` /
`gen_host_doc.py` / `gen_ts_ids.py` are the authoritative consumers and use
`official_handlers.json` instead.  This table is kept for `master_table.json`
(ID -> name -> direction) and for `tools/gen_docs.py`.
"""
import re, json, os, glob

ROOT = "/tmp/fssb"
SRVPKT = os.path.join(ROOT, "program/server/FSServer_Ver_0_8/GameServer/FSGameCommon.h")
CLIPKT = os.path.join(ROOT, "program/client/Current/Source/GameEx/PacketDef.h")

def load_defs(path):
    s = open(path, encoding='latin-1').read()
    d = {}
    for n, v in re.findall(r'#define\s+([A-Za-z0-9_]+)\s+(\d+)', s):
        if re.match(r'^(C2S|S2C|C2H|H2C|C2U|U2C|H2U|U2H|S2G|G2S|S2W|W2S|C2G|G2C)_', n):
            d[int(v)] = n
    return d

srv = load_defs(SRVPKT)
cli = load_defs(CLIPKT)

def direction(name):
    p = re.match(r'^(C2S|S2C|C2H|H2C|C2U|U2C|H2U|U2H|S2G|G2S|S2W|W2S|C2G|G2C)_', name).group(1)
    return {'C2S':'C->S','S2C':'S->C','C2H':'C->Host','H2C':'Host->C','C2U':'C->UDP','U2C':'UDP->C',
            'H2U':'Host->UDP','U2H':'UDP->Host','S2G':'S->Center','G2S':'Center->S','S2W':'S->Web',
            'W2S':'Web->S','C2G':'C->Center','G2C':'Center->C'}[p]

master = {}
for i, n in srv.items():
    master.setdefault(i, {})['server'] = n; master[i]['dir'] = direction(n)
for i, n in cli.items():
    master.setdefault(i, {})['client'] = n; master[i].setdefault('dir', direction(n))

# ---- official client handler extraction (whole client tree) ----
cli_files = glob.glob(os.path.join(ROOT, "program/client/Current/Source/**/*.cpp"), recursive=True)
cli_files += glob.glob(os.path.join(ROOT, "program/client/Current/Source/**/*.h"), recursive=True)
name_to_handler = {}
for f in cli_files:
    s = open(f, encoding='latin-1', errors='replace').read()
    base = os.path.basename(f)
    for m in re.finditer(r'case\s+([A-Z][A-Z0-9_]+)\s*:', s):
        nm = m.group(1)
        seg = s[m.end():m.end()+900]
        cm = re.search(r'(?:(?:m_p\w+|p\w+)\s*->\s*)?((?:Process|Send|TrySend|On)[A-Za-z0-9_]*)\s*\(', seg)
        if cm and nm not in name_to_handler:
            name_to_handler[nm] = (base, cm.group(1))

# ---- official server handler extraction ----
srv_files = glob.glob(os.path.join(ROOT, "program/server/FSServer_Ver_0_8/GameServer/*.cpp"))
srv_files += glob.glob(os.path.join(ROOT, "program/server/FSServer_Ver_0_8/*/*.cpp"))
srv_name_to_handler = {}
for f in srv_files:
    s = open(f, encoding='latin-1', errors='replace').read()
    base = os.path.basename(f)
    for m in re.finditer(r'case\s+([A-Z][A-Z0-9_]+)\s*:', s):
        nm = m.group(1)
        seg = s[m.end():m.end()+900]
        cm = re.search(r'\b(Process_[A-Za-z0-9_]*)\s*\(', seg)
        if cm and nm not in srv_name_to_handler:
            srv_name_to_handler[nm] = (base, cm.group(1))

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
    ch = name_to_handler.get(nm) or name_to_handler.get(nm2)
    sh = srv_name_to_handler.get(nm) or srv_name_to_handler.get(nm2)
    rec['cli_handler'] = f"{ch[1]} ({ch[0]})" if ch else None
    rec['srv_handler'] = f"{sh[1]} ({sh[0]})" if sh else None
    rec['dec'] = dec.get(i)
    out[str(i)] = rec

json.dump(out, open('tools/master_table.json','w'), indent=1)
print("ids:", len(out),
      "cli_handler:", sum(1 for v in out.values() if v['cli_handler']),
      "srv_handler:", sum(1 for v in out.values() if v['srv_handler']),
      "dec:", sum(1 for v in out.values() if v['dec']))
