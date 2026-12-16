#!/usr/bin/env python3
"""Parse the Hex-Rays output FreeStyleU_DEVM.exe.c into a function index and
extract packet-related facts (composer opcodes, dispatch switches, interlayer
packet numbers, log strings, read/write primitive usage)."""
import re, json, sys, os
from collections import defaultdict

SRC = os.path.join(os.path.dirname(__file__), '..', 'FreeStyleU_DEVM.exe.c')
OUT = os.path.join(os.path.dirname(__file__), '..', 'tools', 'out')

FUNC_MARK = re.compile(r'^//----- \(([0-9A-F]{8})\)')
FUNC_HEAD = re.compile(r'^[A-Za-z_].*?\b(sub_[0-9A-F]{6}|unknown_libname_\d+|nullsub_\d+|[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z0-9_`]+)*)\s*\(')

COMPOSER_CTOR = re.compile(r'CPacketComposer::possible_ctor_or_dtor_0\(\s*([^,]+),\s*([^)]+)\)')
DECOMPOSER_OP = re.compile(r'sub_C6EFF0\(\s*(?:\(int\))?\s*([^)]+)\)')
SWITCH = re.compile(r'switch\s*\(\s*([^)]+)\)')
CASE = re.compile(r'case\s+(0x[0-9A-Fa-f]+u?|-?\d+u?)\s*:')
INTERLAYER_SEND = re.compile(r'sub_C6E600\(\s*(\d+)')
INTERLAYER_DISP = re.compile(r'sub_C6E650\(\s*(\d+)\s*,\s*(\d+)')
LOGCALL = re.compile(r'sub_5A7FD0\(')
STRING = re.compile(r'"((?:[^"\\]|\\.)*)"')

# packet IO primitives
WRITES = {  # composer write helpers
    'sub_C6F530': 'w_bytes', 'sub_C6F580': 'w_u16p', 'sub_C6F5C0': 'w_i16',
    'sub_C6F600': 'w_i16b', 'sub_C6F640': 'w_u8p', 'sub_C6F680': 'w_u8',
    'sub_C6F6C0': 'w_u32p', 'sub_C6F700': 'w_u32a', 'sub_C6F740': 'w_i32',
    'sub_C6F780': 'w_i32b', 'sub_C6F7C0': 'w_u32b', 'sub_C6F800': 'w_i32c',
    'sub_C6F840': 'w_f32p', 'sub_C6F880': 'w_f32', 'sub_C6F8C0': 'w_u8b',
}
READS = {  # decomposer read helpers
    'sub_C6F080': 'r_bytes', 'sub_C6F0E0': 'r_u8a', 'sub_C6F140': 'r_u16',
    'sub_C6F1A0': 'r_u32a', 'sub_C6F200': 'r_u32b', 'sub_C6F260': 'r_u32c',
    'sub_C6F2C0': 'r_u32d', 'sub_C6F320': 'r_u8b',
}
IO = set(WRITES) | set(READS) | {'sub_C6EFF0', 'sub_C6F020', 'sub_C6F050', 'sub_C6F4C0', 'sub_C6F530'}
CALL = re.compile(r'\b(sub_[0-9A-F]{6}|[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z0-9_`]+)*)\s*\(')

def main():
    funcs = []  # dicts: addr, start, sig, end
    with open(SRC, 'r', encoding='utf-8', errors='replace') as f:
        lines = f.readlines()
    print(f"total lines: {len(lines)}", file=sys.stderr)

    # pass 1: function boundaries
    marks = []
    for i, ln in enumerate(lines):
        m = FUNC_MARK.match(ln)
        if m:
            marks.append((i, m.group(1)))
    print(f"functions: {len(marks)}", file=sys.stderr)
    for idx, (i, addr) in enumerate(marks):
        end = marks[idx + 1][0] if idx + 1 < len(marks) else len(lines)
        sig = ''
        for j in range(i + 1, min(i + 6, end)):
            if lines[j].strip() and not lines[j].startswith('//'):
                sig = lines[j].rstrip()
                break
        funcs.append({'addr': addr, 'start': i, 'end': end, 'sig': sig})

    # pass 2: per-function extraction
    results = []
    for fn in funcs:
        body = lines[fn['start']:fn['end']]
        rec = {'addr': fn['addr'], 'start': fn['start'] + 1, 'end': fn['end'],
               'sig': fn['sig'], 'compose': [], 'dispatch': [], 'interlayer': [],
               'strings': [], 'io': [], 'log': []}
        cur_opvar = None
        switch_var = None
        groups = {}  # switch_var -> list of cases
        for k, ln in enumerate(body):
            for m in COMPOSER_CTOR.finditer(ln):
                rec['compose'].append({'var': m.group(1).strip(), 'op': m.group(2).strip(),
                                       'line': fn['start'] + k + 1})
            m = DECOMPOSER_OP.search(ln)
            if m:
                cur_opvar = m.group(1).strip()
                rec.setdefault('opvars', []).append(cur_opvar)
            m = SWITCH.search(ln)
            if m:
                switch_var = m.group(1).strip()
                groups.setdefault(switch_var, [])
            m = CASE.search(ln)
            if m and switch_var:
                try:
                    cval = int(m.group(1).rstrip('u'), 0)
                    tgt = None
                    for j in range(k + 1, min(k + 9, len(body))):
                        cm = CALL.search(body[j])
                        if cm and body[j].strip() not in ('break;', 'default:'):
                            tgt = cm.group(1)
                            break
                    groups[switch_var].append({'case': cval, 'line': fn['start'] + k + 1,
                                               'target': tgt})
                except ValueError:
                    pass
            # equality comparisons against params/vars (if-chain dispatch)
            for em in re.finditer(r'\b([A-Za-z_]\w*)\s*==\s*(0x[0-9A-Fa-f]+u?|\d{3,5})\b', ln):
                try:
                    val = int(em.group(2).rstrip('u'), 0)
                except ValueError:
                    continue
                rec.setdefault('eq', []).append({'var': em.group(1), 'val': val,
                                                 'line': fn['start'] + k + 1})
            m = INTERLAYER_SEND.search(ln)
            if m:
                rec['interlayer'].append({'kind': 'build', 'num': int(m.group(1)),
                                          'line': fn['start'] + k + 1})
            m = INTERLAYER_DISP.search(ln)
            if m:
                rec['interlayer'].append({'kind': 'dispatch', 'layer': int(m.group(1)),
                                          'num': int(m.group(2)), 'line': fn['start'] + k + 1})
            for name in CALL.findall(ln):
                if name in IO:
                    rec['io'].append({'fn': name, 'kind': WRITES.get(name) or READS.get(name) or name,
                                      'line': fn['start'] + k + 1, 'text': ln.strip()[:200]})
            if 'sub_5A7FD0(' in ln:
                # collect strings in this call (may span lines)
                chunk = ''.join(body[k:k + 6])
                strs = STRING.findall(chunk)
                rec['log'].append({'line': fn['start'] + k + 1, 'strings': strs[:4]})
            for s in STRING.findall(ln):
                if len(s) > 3 and not s.startswith('%') and ('Packet' in s or 'packet' in s
                        or 'Login' in s or 'Process' in s):
                    rec['strings'].append({'line': fn['start'] + k + 1, 's': s})
        # only keep functions with packet relevance
        rec['dispatch'] = groups
        if rec['compose'] or rec['dispatch'] or rec['interlayer'] or rec['log'] or rec['io']:
            results.append(rec)

    os.makedirs(OUT, exist_ok=True)
    with open(os.path.join(OUT, 'funcs.json'), 'w') as f:
        json.dump(results, f, indent=1)
    # index by line for quick lookup
    with open(os.path.join(OUT, 'func_index.json'), 'w') as f:
        json.dump({r['addr']: {'start': r['start'], 'end': r['end'], 'sig': r['sig']}
                   for r in results}, f, indent=1)
    print(f"relevant functions: {len(results)}", file=sys.stderr)

    # summary stats
    ops_compose = defaultdict(set)
    for r in results:
        for c in r['compose']:
            ops_compose[c['op']].add(r['addr'])
    print(f"distinct composer opcodes (const): {len(ops_compose)}", file=sys.stderr)
    with open(os.path.join(OUT, 'compose_ops.json'), 'w') as f:
        json.dump({k: sorted(v) for k, v in sorted(ops_compose.items())}, f, indent=1)

if __name__ == '__main__':
    main()
