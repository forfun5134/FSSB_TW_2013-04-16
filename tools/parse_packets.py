#!/usr/bin/env python3
"""Parse IDA decompilation to index packet-related activity per function."""
import re, json, sys, os

SRC = "FreeStyleU_DEVM.exe.c"

func_re = re.compile(r'^//----- \(([0-9A-Fa-f]+)\) -+')
# function definition line: e.g. "int __thiscall sub_C72F40(...)" or "_DWORD *__cdecl ..."
def_re = re.compile(r'^(?:(?:[A-Za-z_][\w:<>~* ]*?)\s+)?(\w+)\s*\(')

funcs = []  # list of dicts: addr, name, start, end
cur = None
with open(SRC, 'r', errors='replace') as f:
    for i, line in enumerate(f, 1):
        m = func_re.match(line)
        if m:
            if cur:
                cur['end'] = i-1
                funcs.append(cur)
            cur = {'addr': int(m.group(1),16), 'start': i, 'end': None, 'name': None, 'lines': []}
            continue
        if cur is not None:
            cur['lines'].append((i, line.rstrip('\n')))
            if cur['name'] is None:
                # first non-empty line after marker that looks like a definition
                s = line.strip()
                if s and not s.startswith('//') and not s.startswith('#'):
                    dm = re.match(r'^(?:[A-Za-z_][\w:<>~* ]*?)\s+(__thiscall\s+|__cdecl\s+|__stdcall\s+|__fastcall\s+)?(\w+)\s*\(', s)
                    if dm:
                        cur['name'] = dm.group(2)
                    else:
                        # maybe the signature spans lines; keep first token
                        cur['name'] = s.split('(')[0].split()[-1] if s.split('(')[0].split() else s
if cur:
    cur['end'] = 1898268
    funcs.append(cur)

print("functions:", len(funcs), file=sys.stderr)

# index by address
idx = {f['addr']: f for f in funcs}

def find_func_at(lineno):
    # binary search
    lo, hi = 0, len(funcs)-1
    while lo <= hi:
        mid = (lo+hi)//2
        f = funcs[mid]
        if lineno < f['start']:
            hi = mid-1
        elif lineno > f['end']:
            lo = mid+1
        else:
            return f
    return None

# collect sends
send_re = re.compile(r'sub_C6E600\(\s*(\d+)')
composer_re = re.compile(r'CPacketComposer::possible_ctor_or_dtor_0\(\s*\w+\s*,\s*(\d+)')
case_re = re.compile(r'case\s+(\d+)\s*:')

results = []
for f in funcs:
    sends = []
    composers = []
    cases = []
    for (ln, line) in f['lines']:
        for m in send_re.finditer(line):
            sends.append((int(m.group(1)), ln))
        for m in composer_re.finditer(line):
            composers.append((int(m.group(1)), ln))
        for m in case_re.finditer(line):
            cases.append((int(m.group(1)), ln))
    if sends or composers or cases:
        results.append({
            'addr': f['addr'], 'name': f['name'], 'start': f['start'], 'end': f['end'],
            'sends': sorted(set(x[0] for x in sends)),
            'composers': sorted(set(x[0] for x in composers)),
            'cases': sorted(set(x[0] for x in cases)),
        })

with open('tools/packet_index.json','w') as out:
    json.dump(results, out)
print("funcs with packet activity:", len(results), file=sys.stderr)
