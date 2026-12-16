#!/usr/bin/env python3
"""Dump vtables from the PE and map entries to decompiled function addresses."""
import struct, re, sys, os, json

EXE = os.path.join(os.path.dirname(__file__), '..', 'FreeStyleU_DEVM.exe')
C = os.path.join(os.path.dirname(__file__), '..', 'FreeStyleU_DEVM.exe.c')
IMAGEBASE = 0x400000

def load():
    d = open(EXE, 'rb').read()
    e_lfanew = struct.unpack_from('<I', d, 0x3C)[0]
    coff = e_lfanew + 4
    nsec = struct.unpack_from('<H', d, coff + 2)[0]
    optsz = struct.unpack_from('<H', d, coff + 16)[0]
    opt = coff + 20
    secs = []
    sec = opt + optsz
    for i in range(nsec):
        o = sec + i * 40
        name = d[o:o+8].rstrip(b'\0').decode(errors='replace')
        vsz, va, rsz, raw = struct.unpack_from('<IIII', d, o + 8)
        secs.append((name, va, raw, rsz))
    return d, secs

def va2off(va, secs):
    rva = va - IMAGEBASE
    for name, sva, raw, rsz in secs:
        if sva <= rva < sva + rsz:
            return raw + (rva - sva)
    return None

def main():
    d, secs = load()
    # collect function addresses from the .c
    addrs = set()
    names = {}
    with open(C, 'r', encoding='utf-8', errors='replace') as f:
        for line in f:
            m = re.match(r'^//----- \(([0-9A-F]{8})\)', line)
            if m:
                addrs.add(int(m.group(1), 16))
    # find vtable symbol addresses from comments "using guessed type void *X::`vftable'"
    vt = {}
    with open(C, 'r', encoding='utf-8', errors='replace') as f:
        for line in f:
            m = re.search(r'([0-9A-F]{6,8}): using guessed type void \*(.+?)`vftable', line)
            if m:
                vt[int(m.group(1), 16)] = m.group(2)
    out = {}
    for va, name in sorted(vt.items()):
        off = va2off(va, secs)
        if off is None:
            continue
        entries = []
        for i in range(64):
            p = struct.unpack_from('<I', d, off + 4 * i)[0]
            if p == 0:
                break
            # possible pointer into .text
            if 0x401000 <= p < 0x106D000:
                entries.append((i, hex(p), p in addrs))
            else:
                break
        out.setdefault(name, []).append((hex(va), entries))
    res = {}
    for name, lst in out.items():
        res[name] = lst
    json.dump(res, open(os.path.join(os.path.dirname(__file__), 'out', 'vtables.json'), 'w'), indent=1)
    # print a few interesting ones
    for key in res:
        if any(s in key for s in ('CLogicLayer', 'CPacket', 'CTCP', 'CInterfaceLayer_Game', 'CObserverSystem')):
            print('==', key)
            for va, entries in res[key]:
                print(' @', va, 'entries:', len(entries))
                for i, a, known in entries[:80]:
                    print(f'   [{i}] {a} {"" if known else "??"}')

if __name__ == '__main__':
    main()
