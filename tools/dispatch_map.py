#!/usr/bin/env python3
"""Extract case->handler mapping from packet dispatchers in the decompiled client."""
import re, json, sys
SRC = "FreeStyleU_DEVM.exe.c"
lines = open(SRC, 'r', errors='replace').read().splitlines()
func_re = re.compile(r'^//----- \(([0-9A-Fa-f]+)\) -+')
funcs = []; cur = None
for i, l in enumerate(lines, 1):
    m = func_re.match(l)
    if m:
        if cur: cur['end'] = i-1; funcs.append(cur)
        cur = {'addr': int(m.group(1),16), 'start': i, 'end': None, 'name': '?'}
    elif cur is not None and cur['name'] == '?':
        s = l.strip()
        if s and not s.startswith('//') and not s.startswith('#'):
            dm = re.match(r'^(?:[A-Za-z_][\w:<>~* ]*?)\s+(__thiscall\s+|__cdecl\s+|__stdcall\s+|__fastcall\s+)?(\w+)\s*\(', s)
            cur['name'] = dm.group(2) if dm else (s.split('(')[0].split()[-1] if s.split('(')[0].split() else s)
if cur: cur['end'] = len(lines); funcs.append(cur)
idx = {f['addr']: f for f in funcs}
def getbody(a):
    f = idx[a]; return lines[f['start']:f['end']]

def parse_switch(a):
    body = getbody(a); out = []; pending = []; curcase = None
    for l in body:
        s = l.strip()
        m = re.match(r'^(?:case\s+([0-9A-Fa-fx]+)\s*:|default\s*:)', s)
        if m:
            if curcase is not None: out.append((curcase, pending))
            curcase = int(m.group(1), 0) if m.group(1) else -1
            pending = []; continue
        if re.match(r'^LABEL_\d+:', s):
            if curcase is not None: out.append((curcase, pending)); curcase = None; pending = []
            continue
        if curcase is not None:
            cm = re.search(r'(sub_[0-9A-Fa-f]+|unknown_libname_\d+)\s*\(', s)
            if cm and 'goto' not in s: pending.append((cm.group(1), s))
    if curcase is not None: out.append((curcase, pending))
    return out

result = {}
for addr in [0xA4BE60, 0xA60CD0, 0x5F5FD0, 0x994950, 0xA28430, 0xFE0300]:
    f = idx[addr]
    print("="*70); print(f"{addr:#x} {f['name']} {f['start']}-{f['end']}")
    vals = parse_switch(addr)
    print("cases:", len(vals))
    d = {}
    for c, hs in sorted(vals):
        hs2 = []
        for h, l in hs:
            if h not in hs2: hs2.append(h)
        d[c] = hs2
        print(f"  {c}: {hs2}")
    result[hex(addr)] = d
json.dump(result, open('tools/dispatch_map.json','w'), indent=1)
