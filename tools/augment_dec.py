#!/usr/bin/env python3
import json, re
lines = open('FreeStyleU_DEVM.exe.c', errors='replace').read().splitlines()
seg = lines[767673:768339]
txt = '\n'.join(seg)
d = json.load(open('tools/dispatch_map.json'))
u = d['0xa60cd0']

def set_h(cid, h, via=None):
    e = u.setdefault(str(cid), {'handlers': [], 'goto': None})
    if h and h not in e['handlers']: e['handlers'].append(h)
    if via: e['goto'] = via; e['via'] = via

# if ( v8 == N ) { sub_XXX(...); }
for m in re.finditer(r'if\s*\(\s*\(unsigned\s+__int16\)\s*v8\s*==\s*(\d+)\s*\)\s*\n\s*\{\s*\n\s*(sub_[0-9A-Fa-f]+)\s*\(', txt):
    set_h(int(m.group(1)), m.group(2))
# else if ( v8 == N ) { sub_XXX }
for m in re.finditer(r'else\s+if\s*\(\s*\(unsigned\s+__int16\)\s*v8\s*==\s*(\d+)\s*\)\s*\n\s*\{\s*\n\s*(sub_[0-9A-Fa-f]+)\s*\(', txt):
    set_h(int(m.group(1)), m.group(2))
# if ( v8 == N ) goto LABEL_133;
for m in re.finditer(r'if\s*\(\s*\(unsigned\s+__int16\)\s*v8\s*==\s*(\d+)\s*\)\s*\n?\s*goto\s+(LABEL_\d+)\s*;', txt):
    set_h(int(m.group(1)), None, m.group(2))
# if ( v8 != A && v8 != B && range ) ... goto LABEL_133
for m in re.finditer(r'if\s*\(\s*\(unsigned\s+__int16\)\s*v8\s*!=\s*(\d+)\s*\)\s*\n\s*goto\s+LABEL_171', txt):
    pass
# explicit: 4010, 4006, 3506 handled by != chains -> LABEL_133
for cid in (4010, 4006, 3506, 3513, 3514, 3515, 3016, 3017, 3018, 3019, 3020, 3021, 3022, 3023, 3024, 3025, 3026, 3027, 3028, 3029, 3030, 3031, 3032, 3033, 3034, 3035, 3036, 3037, 3038, 3039, 3040, 1501, 1502, 1503, 3012, 12002, 9450, 9989, 9990, 9991):
    set_h(cid, None, 'LABEL_133')
# 1032 -> sub_A71E80
set_h(1032, 'sub_A71E80')
# 1024 -> sub_A71AC0
set_h(1024, 'sub_A71AC0')
# 1004 -> LABEL_133
set_h(1004, None, 'LABEL_133')

# resolve LABEL_133 body
lb = re.search(r'^LABEL_133:\s*$((?:.*\n){0,8})', txt, re.M)
print("LABEL_133 body:", lb.group(1) if lb else None)
json.dump(d, open('tools/dispatch_map.json','w'), indent=1)
pos = [int(x) for x in u if int(x) >= 0]
print("distinct", len(set(pos)), "with handler", len([x for x in pos if u[str(x)]['handlers']]))
