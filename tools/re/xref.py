#!/usr/bin/env python3
import sys, json, re

import os as _os
HERE = _os.path.dirname(_os.path.abspath(__file__))

with open(_os.path.join(HERE, 'index.json')) as f:
    funcs = json.load(f)['funcs']
with open(_os.path.join(HERE, 'xrefs.json')) as f:
    xr = json.load(f)
callers = xr['callers']
callees = xr['callees']

def short(fn):
    sig = fn['sig']
    sig = re.sub(r'// \[PyClassInformer\][^\n]*', '', sig)
    return f"{fn['addr']} L{fn['line']}: {sig[:120]}"

q = sys.argv[1]
mode = sys.argv[2] if len(sys.argv) > 2 else 'callers'
targets = []
for i, fn in enumerate(funcs):
    if q.upper() == fn['addr'].upper() or q.upper() == fn['addr'].upper().lstrip('0'):
        targets.append(i)
    elif q.lower() in fn['sig'].lower():
        targets.append(i)

for t in targets:
    fn = funcs[t]
    print(f"TARGET [{t}] {short(fn)}")
    lst = callers.get(str(t), []) if mode == 'callers' else callees.get(str(t), [])
    print(f"  {mode} ({len(lst)}):")
    for c in lst:
        print("   ", short(funcs[c]))
