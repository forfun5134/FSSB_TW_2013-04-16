#!/usr/bin/env python3
"""Extract packet-id -> handler mapping from the decompiled client dispatchers."""
import re, json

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

CASE_RE = re.compile(r'^case\s+((?:0[xX][0-9A-Fa-f]+|\d+)[uUlL]*)\s*:')
GOTO_RE = re.compile(r'^goto\s+(LABEL_\d+)\s*;')
LABEL_RE = re.compile(r'^(LABEL_\d+)\s*:')
CALL_RE = re.compile(r'((?:sub_[0-9A-Fa-f]+|unknown_libname_\d+))\s*\(')

def parse_switch(a):
    body = getbody(a)
    out = {}; label_bodies = {}
    state = {'group': [], 'pending': [], 'gotos': [], 'label': None}
    def commit():
        g = state['group']
        if g:
            for c in g:
                e = out.setdefault(c, {'handlers': [], 'goto': None})
                for h in state['pending']:
                    if h not in e['handlers']: e['handlers'].append(h)
                if state['gotos']: e['goto'] = state['gotos'][-1]
        state['group'] = []; state['pending'] = []; state['gotos'] = []
    for l in body:
        s = l.strip()
        lm = LABEL_RE.match(s)
        if lm:
            commit()
            state['label'] = lm.group(1)
            label_bodies.setdefault(state['label'], [])
            continue
        m = CASE_RE.match(s)
        if m:
            if state['pending'] or state['gotos']:
                commit()
            state['label'] = None
            state['group'].append(int(m.group(1).rstrip('uUlL'), 0))
            continue
        if s.startswith('default:'):
            commit(); state['label'] = None
            continue
        if state['label'] is not None:
            cm = CALL_RE.search(s)
            if cm and 'goto' not in s: label_bodies[state['label']].append(cm.group(1))
            continue
        cm = CALL_RE.search(s)
        if state['group']:
            if cm and 'goto' not in s: state['pending'].append(cm.group(1))
            g = GOTO_RE.match(s)
            if g: state['gotos'].append(g.group(1))
    commit()
    for k, v in out.items():
        if v['goto'] and not v['handlers']:
            v['handlers'] = label_bodies.get(v['goto'], [])
            v['via'] = v['goto']
    return out

result = {}
for addr in [0xA4BE60, 0xA60CD0]:
    result[hex(addr)] = {str(k): v for k, v in parse_switch(addr).items()}
json.dump(result, open('tools/dispatch_map.json','w'), indent=1)
for k, v in result.items():
    pos = [int(x) for x in v if int(x) >= 0]
    print(k, "distinct", len(set(pos)), "with handler", len([x for x in pos if v[str(x)]['handlers']]))
