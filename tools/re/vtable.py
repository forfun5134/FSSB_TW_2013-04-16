#!/usr/bin/env python3
import sys, re, json
import os as _os
HERE = _os.path.dirname(_os.path.abspath(__file__))

sys.path.insert(0, HERE)
from pe import DATA, u32, cstr

with open(_os.path.join(HERE, 'index.json')) as f:
    funcs = json.load(f)['funcs']
addr_to_fn = {int(fn['addr'], 16): fn for fn in funcs}

rdata_off = 0x106D000 - 0x400000
rdata_end = 0x11A9000 - 0x400000

# Build map of TypeDescriptor VA -> demangled-ish name
td_map = {}
for m in re.finditer(rb'\.\?A[UV][A-Za-z0-9_@?$]+\x00', DATA[rdata_off:rdata_end]):
    va = 0x106D000 + m.start() - 8  # TypeDescriptor starts 8 bytes before name
    name = m.group(0)[:-1].decode('latin1')
    td_map[va] = name

# Find all vtables: scan .rdata for pointers to CompleteObjectLocators whose +12 is in td_map
vtables = []
for off in range(rdata_off, rdata_end - 4, 4):
    col_ptr = int.from_bytes(DATA[off:off+4], 'little')
    if 0x106D000 <= col_ptr < 0x1181000:
        td_ptr = u32(col_ptr + 12)
        if td_ptr in td_map:
            sig = u32(col_ptr)
            if sig in (0, 1):
                obj_off = u32(col_ptr + 4)
                vtbl_va = 0x400000 + off + 4
                entries = []
                p = vtbl_va
                while True:
                    fn_ptr = u32(p)
                    if 0x401000 <= fn_ptr < 0x106D000:
                        entries.append(fn_ptr)
                        p += 4
                    else:
                        break
                vtables.append((vtbl_va, td_map[td_ptr], obj_off, entries))

with open(_os.path.join(HERE, 'vtables.json'), 'w') as f:
    json.dump([{'va': hex(v), 'rtti': n, 'offset': o, 'entries': [hex(e) for e in es]} for v, n, o, es in vtables], f)

if __name__ == '__main__':
    if len(sys.argv) > 1:
        q = sys.argv[1]
        slot = int(sys.argv[2]) if len(sys.argv) > 2 else None
        for v, n, o, es in vtables:
            if q.lower() in n.lower():
                print(f"=== {n} vtable@0x{v:08X} (base_off={o}, {len(es)} slots) ===")
                if slot is not None:
                    if slot < len(es):
                        fn = addr_to_fn.get(es[slot])
                        print(f"  [{slot}] (+0x{slot*4:X}): 0x{es[slot]:08X} {fn['sig'][:100] if fn else '?'}")
                else:
                    for idx, e in enumerate(es):
                        fn = addr_to_fn.get(e)
                        s = fn['sig'][:95] if fn else '?'
                        s = re.sub(r'// \[PyClassInformer\][^\n]*', '', s)
                        print(f"  [{idx:3d}] (+0x{idx*4:03X}): 0x{e:08X} {s}")
    else:
        print(f"Total vtables: {len(vtables)}")
