#!/usr/bin/env python3
"""Extractor for JCE PGFN v2 .pak archives used by FreeStyle TW 2013.
Header (24 bytes): 'PGFN' u32 version=2, 16 reserved zero bytes.
Entry header (20 bytes) followed by NUL-terminated filename and raw data:
  +0  u32 flags_or_namelen
  +4  u32 name_len (includes NUL)
  +8  u32 data_start (absolute file offset)
  +12 u32 data_len
  +16 u32 data_end (= data_start + data_len; next entry begins at data_end)
"""
import os as _os, sys, struct

HERE = _os.path.dirname(_os.path.abspath(__file__))

def unpack(path, out_dir):
    with open(path, 'rb') as f:
        d = f.read()
    if d[:4] != b'PGFN':
        raise ValueError(f'{path}: not PGFN (magic={d[:4]!r})')
    ver = struct.unpack_from('<I', d, 4)[0]
    if ver != 2:
        raise ValueError(f'{path}: unsupported PGFN version {ver}')
    _os.makedirs(out_dir, exist_ok=True)
    off = 24
    count = 0
    while off + 20 <= len(d):
        flags, nlen, start, length, end = struct.unpack_from('<IIIII', d, off)
        if nlen == 0 or nlen > 512 or end > len(d) or start + length != end:
            break
        name_raw = d[off+20:off+20+nlen]
        name = name_raw.rstrip(b'\x00').decode('cp950', errors='replace')
        name = name.replace('\\', '/').lstrip('/')
        if '..' in name.split('/'):
            raise ValueError('unsafe path')
        dst = _os.path.join(out_dir, name)
        _os.makedirs(_os.path.dirname(dst), exist_ok=True)
        with open(dst, 'wb') as out:
            out.write(d[start:end])
        count += 1
        off = end
    return count

if __name__ == '__main__':
    pak = sys.argv[1]
    out = sys.argv[2] if len(sys.argv) > 2 else _os.path.join(HERE, 'extracted', _os.path.splitext(_os.path.basename(pak))[0])
    n = unpack(pak, out)
    print(f'{pak}: extracted {n} files -> {out}')
