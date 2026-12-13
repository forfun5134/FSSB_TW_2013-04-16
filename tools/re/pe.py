#!/usr/bin/env python3
import struct, re, sys

import os as _os
HERE = _os.path.dirname(_os.path.abspath(__file__))

EXE = _os.path.join(_os.path.dirname(_os.path.dirname(HERE)), 'FreeStyleU_DEVM.exe')
with open(EXE, 'rb') as f:
    DATA = f.read()

def _load_sections():
    """Parse PE section headers -> list of (name, va_start, vsize, raw_ptr, raw_size).

    NOTE: `VA - ImageBase == file_offset` ONLY holds for .text/.rdata and the
    initialized prefix of .data (VA < 0x11A9000). Beyond .data's SizeOfRawData
    (0x11A9000..0x1209000) is zero-filled BSS — reading the file at VA-0x400000
    there actually returns .rsrc bytes! .export/.import also have raw_ptr != RVA.
    """
    pe_off = struct.unpack_from('<I', DATA, 0x3C)[0]
    image_base = struct.unpack_from('<I', DATA, pe_off + 24 + 28)[0]
    num_sec = struct.unpack_from('<H', DATA, pe_off + 6)[0]
    opt_size = struct.unpack_from('<H', DATA, pe_off + 20)[0]
    sec_off = pe_off + 24 + opt_size
    secs = []
    for i in range(num_sec):
        off = sec_off + 40 * i
        name = DATA[off:off+8].rstrip(b'\x00').decode('latin1')
        vsize, rva, rawsize, rawptr = struct.unpack_from('<IIII', DATA, off + 8)
        secs.append((name, image_base + rva, vsize, rawptr, rawsize))
    return secs


SECTIONS = _load_sections()


def read_va(va, size):
    if size <= 0:
        return b''
    for _name, vstart, vsize, rawptr, rawsize in SECTIONS:
        if vstart <= va < vstart + vsize:
            delta = va - vstart
            if delta >= rawsize:
                return b'\x00' * size  # zero-filled BSS tail (.data >= 0x11A9000)
            avail = min(size, rawsize - delta)
            chunk = DATA[rawptr + delta : rawptr + delta + avail]
            return chunk + b'\x00' * (size - avail)
    return b''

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
        except UnicodeDecodeError:
            continue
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
