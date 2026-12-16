#!/usr/bin/env python3
"""Generate opcode tables from funcs.json: C2S sends, S2C dispatches, interlayer."""
import json, os, re, sys
from collections import defaultdict

OUT = os.path.join(os.path.dirname(__file__), 'out')
fr = json.load(open(os.path.join(OUT, 'funcs.json')))

def func_of(line):
    # linear scan over sorted funcs
    lo, hi = 0, len(fr) - 1
    best = None
    # funcs are in file order
    for r in fr:
        if r['start'] <= line <= r['end']:
            return r
        if r['start'] <= line:
            best = r
    return best

# ---- C2S: sub_C6E600 builds (connection A) ----
c2s_a = defaultdict(list)   # num -> [(addr, line, sig)]
for r in fr:
    for it in r.get('interlayer', []):
        if it['kind'] == 'build':
            c2s_a[it['num']].append((r['addr'], it['line'], r['sig'][:100]))

# ---- C2S: composer opcodes (inner, conn B / P2P) ----
c2s_inner = defaultdict(list)
for r in fr:
    for c in r.get('compose', []):
        c2s_inner[c['op']].append((r['addr'], c['line'], r['sig'][:100]))

# ---- S2C: dispatch groups ----
def cases_of(r):
    out = []
    for var, cases in (r.get('dispatch') or {}).items():
        for c in cases:
            out.append((var, c['case'], c['line']))
    return out

s2c = defaultdict(list)  # opcode(str) -> [(addr, sig, line, var)]
for r in fr:
    for var, case, line in cases_of(r):
        s2c[case].append((r['addr'], r['sig'][:90], line, var))
    for e in (r.get('eq') or []):
        if e['var'] in ('v21', 'v32', 'a2', 'v19', 'v8', 'v2', 'v31', 'v4') and e['val'] >= 100:
            s2c[str(e['val'])].append((r['addr'], r['sig'][:90], e['line'], 'eq:' + e['var']))

# ---- log strings per function ----
logs = {}
for r in fr:
    if r.get('log'):
        logs[r['addr']] = [s for lg in r['log'] for s in lg['strings']]

json.dump({'c2s_a': {k: v for k, v in c2s_a.items()},
           'c2s_inner': {k: v for k, v in c2s_inner.items()},
           'logs': logs}, open(os.path.join(OUT, 'opcode_index.json'), 'w'), indent=1)

def fmt_num(k):
    try:
        return str(int(k))
    except Exception:
        return k

print("=== C2S connection-A (sub_C6E600) opcode -> senders ===")
for k in sorted(c2s_a, key=lambda x: int(x)):
    sigs = sorted(set((a, s) for a, l, s in c2s_a[k]))
    print(f"{k}: " + " | ".join(f"{a} {s[:70]}" for a, s in sigs[:4]))

print("\n=== inner composer opcodes -> composers ===")
for k in sorted(c2s_inner, key=lambda x: (not x.isdigit(), int(x) if x.isdigit() else 0)):
    sigs = sorted(set((a, s) for a, l, s in c2s_inner[k]))
    print(f"{k}: " + " | ".join(f"{a} {s[:70]}" for a, s in sigs[:4]))
