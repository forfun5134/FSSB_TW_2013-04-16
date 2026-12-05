#!/usr/bin/env python3
"""Extract every client packet-compose site (sub_C6E600) from the exe's
Hex-Rays output, with the enclosing function and the raw buffer setup lines."""
import json
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, 'FreeStyleU_DEVM.exe.c')
OUT = os.path.join(ROOT, 'tools', 'compose_sites.json')

lines = open(SRC, encoding='utf-8', errors='ignore').read().splitlines()

# map line -> enclosing function header
hdr_at = {}
cur = None
for i, l in enumerate(lines):
    if l.startswith('//----- ('):
        cur = l
    hdr_at[i] = cur

sites = {}
for i, l in enumerate(lines):
    m = re.search(r'sub_C6E600\((\d+)\s*,\s*([^,]+),', l)
    if not m:
        continue
    pid = int(m.group(1))
    length = m.group(2).strip()
    # collect the preceding ~25 lines of the function body for buffer setup
    h = hdr_at.get(i)
    fn = ''
    if h:
        # header is like '//----- (00A2B300) ---------'
        m2 = re.search(r'\((00[0-9A-F]+)\)', h)
        fn = m2.group(1) if m2 else h
    # find function signature (next non-empty line after header)
    sig = ''
    if h:
        j = lines.index(h) if False else None
    # search backwards for the signature line (contains '(' and ends with '{')
    for k in range(i, max(0, i - 80), -1):
        s = lines[k].strip()
        if s.endswith('{') and ('(' in s) and not s.startswith('//'):
            sig = s
            break
    # buffer setup: assignments between sig and call
    setup = []
    if sig:
        try:
            si = next(x for x in range(i, max(0, i - 120), -1)
                      if lines[x].strip() == sig)
        except StopIteration:
            si = i - 40
        for x in range(si, i):
            s = lines[x].strip()
            if re.search(r'(=\s*[^;]+;|memcpy|memset|struct\.pack)', s):
                setup.append(s)
    sites.setdefault(str(pid), []).append(dict(
        addr=fn, sig=sig, length=length, setup=setup[-14:]))

json.dump(sites, open(OUT, 'w'), ensure_ascii=False, indent=1)
print('ids with compose sites:', len(sites))
print('total sites:', sum(len(v) for v in sites.values()))
