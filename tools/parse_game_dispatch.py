#!/usr/bin/env python3
"""Parse the game-layer packet dispatcher (sub_A28430 @ 0xA28430) from the
decompiled listing and emit id -> handler mappings.

Approach: walk the function linearly, track the current "id variable" (the
variable tested by == / case / switch) and any pending `vX -= base`.  A
pending offset is applied when the next switch/case is seen.  Every handler
call (sub_XXXXXX or vtable slot) is attributed to the id(s) currently in
scope.  `if (v == A || v == B)` lines put both A and B in scope.
"""
import re, json

SRC = '/home/user/FSSB_TW_2013-04-16/FreeStyleU_DEVM.exe.c'
START = 743510
END = 744121

lines = open(SRC, encoding='latin-1', errors='replace').read().splitlines()[START-1:END]

idvar = 'v21'   # first packet-num variable used before the first switch
offset = 0
pending = None
cur_ids = []
out = []

SWITCH_RE = re.compile(r'\bswitch\s*\(\s*(\w+)\s*\)')
SUB_RE = re.compile(r'\b(sub_[0-9A-Fa-f]+)\s*\(')
VTBL_RE = re.compile(r'\*\(_DWORD\s*\*\)\s*\w+\s*\+\s*(\d+)\)\)\s*\(')
SUB_OFF_RE = re.compile(r'\b(\w+)\s*-=\s*(\d+)')
CASE_RE = re.compile(r'case\s+(\d+)\s*:')
EQ_RE = re.compile(r'\b(\w+)\s*==\s*(\d+)\b')
GT_RE = re.compile(r'\b(\w+)\s*>\s*(\d+)\b')
GE_RE = re.compile(r'\b(\w+)\s*>=\s*(\d+)\b')
LE_RE = re.compile(r'\b(\w+)\s*<=\s*(\d+)\b')

for raw in lines:
    s = raw.strip()
    if not s:
        continue

    m = SUB_OFF_RE.search(s)
    if m and m.group(1) == idvar:
        pending = int(m.group(2))
        cur_ids = []
        continue

    # the packet-num variable is reassigned from v31 (v21 -> v14)
    m = re.search(r'\b(\w+)\s*=\s*\(unsigned __int16\)v31\b', s)
    if m:
        idvar = m.group(1)
        cur_ids = []
        continue

    m = SWITCH_RE.search(s)
    if m:
        idvar = m.group(1)
        if pending is not None:
            offset = pending
            pending = None
        else:
            offset = 0
        cur_ids = []
        continue

    m = CASE_RE.match(s)
    if m and idvar:
        cur_ids = [int(m.group(1)) + offset]
        continue

    # comparisons (there may be several on one line: `v == 1 || v == 2`,
    # `v > 1500 && v <= 1503`, `v >= 15005 || v == 9303 || v == 9450`)
    ops = []
    for m in EQ_RE.finditer(s):
        if m.group(1) == idvar:
            ops.append(int(m.group(2)))
    for m in GT_RE.finditer(s):
        if m.group(1) == idvar:
            ops.append(('>', int(m.group(2))))
    for m in GE_RE.finditer(s):
        if m.group(1) == idvar:
            ops.append(('>=', int(m.group(2))))
    for m in LE_RE.finditer(s):
        if m.group(1) == idvar:
            ops.append(('<=', int(m.group(2))))
    if ops:
        cur_ids = ops
        continue

    if 'goto LABEL_53' in s:
        for cid in cur_ids:
            out.append((cid, 'UI(LABEL_53)'))
        continue

    m = SUB_RE.search(s)
    if m:
        for cid in cur_ids:
            out.append((cid, m.group(1)))
        continue

    m = VTBL_RE.search(s)
    if m:
        for cid in cur_ids:
            out.append((cid, f'vtbl+{int(m.group(1))//4}'))
        continue

res = {}
for cid, h in out:
    if cid is None:
        continue
    res.setdefault(cid, [])
    if h not in res[cid]:
        res[cid].append(h)

def sortkey(x):
    if isinstance(x, tuple):
        return (1, x[1])
    return (2, x)
for k in sorted(res, key=sortkey):
    print(k, res[k])
print('total mapped ids:', len(res))
json.dump({str(k): v for k, v in res.items()}, open('tools/game_dispatch.json', 'w'), indent=1)
