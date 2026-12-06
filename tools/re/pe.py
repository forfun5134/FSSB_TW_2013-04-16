#!/usr/bin/env python3
import struct, re, sys

import os as _os
HERE = _os.path.dirname(_os.path.abspath(__file__))

EXE = _os.path.join(_os.path.dirname(_os.path.dirname(HERE)), 'FreeStyleU_DEVM.exe')
with open(EXE, 'rb') as f:
    DATA = f.read()

def read_va(va, size):
    # VA - 0x400000 == file offset for .text, .rdata, .data in this binary
    off = va - 0x400000
    if off < 0 or off >= len(DATA):
        return b''
    return DATA[off:off+size]

def u32(va):
    b = read_va(va, 4)
    return struct.unpack('<I', b)[0] if len(b) == 4 else 0

def cstr(va, maxlen=512):
    b = read_va(va, maxlen)
    idx = b.find(b'\x00')
    if idx >= 0:
        b = b[:idx]
    return b

def cstr_guess(va):
    b = cstr(va)
    for enc in ('utf-8', 'big5', 'cp949', 'gbk', 'latin1'):
        try:
            s = b.decode(enc)
            if enc != 'latin1':
                return s
        except Exception:
            pass
    return b.decode('latin1', errors='replace')

if __name__ == '__main__':
    if sys.argv[1] == 'str':
        va = int(sys.argv[2], 16)
        print(repr(cstr_guess(va)))
    elif sys.argv[1] == 'dwords':
        va = int(sys.argv[2], 16)
        n = int(sys.argv[3]) if len(sys.argv) > 3 else 16
        for i in range(n):
            v = u32(va + i*4)
            extra = ''
            if 0x106D000 <= v < 0x1181000:
                s = cstr(v, 64)
                if s and all(32 <= c < 127 or c >= 128 for c in s):
                    extra = ' -> ' + repr(cstr_guess(v))[:80]
            print(f"  +0x{i*4:02X}: 0x{v:08X}{extra}")
    elif sys.argv[1] == 'rtti':
        # Find RTTI Complete Object Locator for class name substring
        # Search .rdata for ".?AV<class_name>@@"
        q = sys.argv[2].encode()
        rdata_off = 0x106D000 - 0x400000
        rdata = DATA[rdata_off:0x1181000-0x400000]
        for m in re.finditer(re.escape(q), rdata):
            s_off = rdata_off + m.start()
            # find start of .?AV or .?AU
            start = DATA.rfind(b'.?A', max(0, s_off-32), s_off+4)
            end = DATA.find(b'\x00', s_off)
            if start != -1 and end != -1:
                va = start + 0x400000
                print(f"TypeDescriptor at 0x{va:08X}: {DATA[start:end].decode('latin1')}")
