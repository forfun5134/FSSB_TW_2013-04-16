#!/usr/bin/env python3
"""Extractor / reader for JCE PGFN v2 .pak archives used by FreeStyle TW 2013.

Disk layout (verified across all 811 .pak files in repo root; client loader
sub_B2E6C0 / sub_B2E0B0 / sub_B2D2E0):
  @0   char[4] 'PGFN'
  @4   u32     version (<= 2)
  @8.. 16B     reserved zeros (in-memory header holds dir_start/dir_end; both 0 on disk)
  @24  u32     entry_count
  @28  entry[entry_count], each chained via next_off:
         +0  u32 name_len   (includes trailing NUL)
         +4  u32 data_off   (absolute file offset == off + 16 + name_len)
         +8  u32 data_len
         +12 u32 next_off   (== data_off + data_len)
         +16 char[name_len] NUL-terminated CP950 filename
         ... raw data[data_len]
  EOF-16 footer: <IIII> ('ICUS' = 0x53554349, 1, 0, 0).

Note: customize/*.bml payloads are XML obfuscated with XOR 0xFF; plain-text
tables such as itemshop.txt are NOT XOR-obfuscated.
"""
import os as _os
import struct
import sys
from typing import Iterator, Tuple

HERE = _os.path.dirname(_os.path.abspath(__file__))


def iter_entries_bytes(d: bytes) -> Iterator[Tuple[bytes, bytes]]:
    """Yield (raw_name_without_nul, raw_payload) for every entry in a PGFN blob."""
    if d[:4] != b'PGFN':
        raise ValueError(f'not PGFN (magic={d[:4]!r})')
    ver = struct.unpack_from('<I', d, 4)[0]
    if ver > 2:
        raise ValueError(f'unsupported PGFN version {ver}')
    (count,) = struct.unpack_from('<I', d, 24)
    off = 28
    limit = len(d) - 16  # trailing 'ICUS' footer
    for _ in range(count):
        if off + 16 > limit:
            raise ValueError(f'truncated PGFN entry header at {off}')
        nlen, start, length, nxt = struct.unpack_from('<IIII', d, off)
        if nlen == 0 or nlen > 512 or off + 16 + nlen > limit or start + length > limit:
            raise ValueError(f'corrupt PGFN entry at {off} (nlen={nlen}, start={start}, len={length})')
        name_raw = d[off + 16:off + 16 + nlen].rstrip(b'\x00')
        yield name_raw, d[start:start + length]
        off = nxt


def iter_entries(path: str) -> Iterator[Tuple[str, bytes]]:
    with open(path, 'rb') as f:
        d = f.read()
    for name_raw, payload in iter_entries_bytes(d):
        yield name_raw.decode('cp950', errors='replace'), payload


def unpack(path: str, out_dir: str, decode_bml: bool = False) -> int:
    """Extract a .pak. Raw bytes are preserved by default; decode_bml=True also XOR-0xFF
    decodes .bml payloads to .xml so text tools can read them without corruption."""
    _os.makedirs(out_dir, exist_ok=True)
    count = 0
    for name, raw in iter_entries(path):
        name = name.replace('\\', '/').lstrip('/')
        if '..' in name.split('/'):
            raise ValueError(f'unsafe path: {name!r}')
        if decode_bml and name.lower().endswith('.bml'):
            raw = bytes(b ^ 0xFF for b in raw)
            name = name[:-4] + '.xml'
        dst = _os.path.join(out_dir, name)
        parent = _os.path.dirname(dst)
        if parent:
            _os.makedirs(parent, exist_ok=True)
        with open(dst, 'wb') as out:
            out.write(raw)
        count += 1
    return count


if __name__ == '__main__':
    args = [a for a in sys.argv[1:] if a != '--decode-bml']
    decode = '--decode-bml' in sys.argv[1:]
    if not args:
        raise SystemExit('usage: unpack_pgfn.py <file.pak> [out_dir] [--decode-bml]')
    pak = args[0]
    out = args[1] if len(args) > 1 else _os.path.join(HERE, 'extracted', _os.path.splitext(_os.path.basename(pak))[0])
    n = unpack(pak, out, decode_bml=decode)
    print(f'{pak}: extracted {n} files -> {out}')
