#!/usr/bin/env python3
"""Map .rdata string VAs (referenced as imm32 in .text) -> enclosing function -> TCP/P2P packet IDs.
Also resolves one hop through direct callers and virtual-slot calls on CLogicLayer_Game vtables.
"""
import os as _os, sys, json, struct, bisect, re
HERE = _os.path.dirname(_os.path.abspath(__file__))
sys.path.insert(0, HERE)
from pe import DATA
from cparse import FUNCS, BODIES, ADDR2IDX

with open(_os.path.join(HERE, 'index.json')) as f:
    FUNCS_J = json.load(f)['funcs']
ADDRS = sorted(int(fn['addr'], 16) for fn in FUNCS_J)
with open(_os.path.join(HERE, 'xrefs.json')) as f:
    CALLERS = json.load(f)['callers']
with open(_os.path.join(HERE, 'inventory.json')) as f:
    INV = json.load(f)
with open(_os.path.join(HERE, 'p2p_layouts.json')) as f:
    P2P = json.load(f)

HANDLER_MAP = {}
for pid, bl in INV['tcp_s2c'].items():
    for b in bl:
        h = b.get('handler')
        if h:
            HANDLER_MAP.setdefault(h, set()).add(f"TCP:{pid}")
for pid, e in P2P.items():
    for k in ('c2h', 'h2c'):
        for b in e[k]:
            h = b.get('handler')
            if h:
                HANDLER_MAP.setdefault(h, set()).add(f"P2P_{k.upper()}:{pid}")
for s in INV.get('tcp_c2s_const', []):
    pass

# game vtable slot -> P2P PIDs that invoke that slot on `this` / game object
GAME_VTABLE = {
    '0x10acf9c': 'GamePlayGround', '0x10ad484': 'GamePractice', '0x10b00d4': 'Game',
}
SLOT_FNS = {}
with open(_os.path.join(HERE, 'vtables.json')) as f:
    for v in json.load(f):
        if v['va'] in GAME_VTABLE:
            for si, ea in enumerate(v['entries']):
                SLOT_FNS.setdefault(ea[2:].upper().zfill(8), set()).add(f"{GAME_VTABLE[v['va']]}.v[{si}](+{si*4})")

def resolve(fa_int, max_depth=3):
    found = set()
    seen = set()
    frontier = [fa_int]
    for _ in range(max_depth + 1):
        nxt = []
        for a in frontier:
            if a in seen:
                continue
            seen.add(a)
            a8 = f"{a:08X}"
            found |= HANDLER_MAP.get(a8, set())
            found |= SLOT_FNS.get(a8, set())
            idx = ADDR2IDX.get(a8)
            if idx is not None:
                for c in CALLERS.get(str(idx), []):
                    nxt.append(int(FUNCS_J[c]['addr'], 16))
        frontier = nxt
    return sorted(found)

def find_str_refs(va_lo=0, va_hi=0x11A9000, substr=None):
    text = DATA[0x1000:0x106D000 - 0x400000]
    rows = []
    with open(_os.path.join(HERE, 'game_strings.txt'), encoding='utf-8', errors='replace') as f:
        for line in f:
            va_s, _, txt = line.rstrip('\n').partition('\t')
            try:
                va = int(va_s, 16)
            except ValueError:
                continue
            if not (va_lo <= va <= va_hi):
                continue
            if substr and not re.search(substr, txt):
                continue
            pat = struct.pack('<I', va)
            pos = 0
            fas = set()
            while True:
                i = text.find(pat, pos)
                if i < 0:
                    break
                fas.add(ADDRS[bisect.bisect_right(ADDRS, 0x401000 + i) - 1])
                pos = i + 1
            rows.append((va, txt, sorted(fas)))
    return rows

if __name__ == '__main__':
    lo = int(sys.argv[1], 16) if len(sys.argv) > 1 else 0
    hi = int(sys.argv[2], 16) if len(sys.argv) > 2 else 0x11A9000
    sub = sys.argv[3] if len(sys.argv) > 3 else None
    for va, txt, fas in find_str_refs(lo, hi, sub):
        tags = set()
        for a in fas:
            tags |= set(resolve(a, 1))
        if fas:
            print(f"0x{va:08X} {txt[:56]:<56} fn={[f'{a:08X}' for a in fas][:3]} -> {sorted(tags)[:6]}")
