#!/usr/bin/env python3
"""Quick lookup: which exe functions handle a given packet id?

Usage: tools/exe_dispatch.py 6300 6301 6302
       tools/exe_dispatch.py --bytes 0x5FC870 [--len 0x200]

Prints, for every `case 0x<id>u:` in FreeStyleU_DEVM.exe.c, the enclosing
function (with its class, when IDA recovered one) and the handler it calls.
Handy to check *which* interface layer actually consumes a packet — the same id
appears in many layer dispatch tables and each one calls a different handler.
"""
import re
import sys

PATH = 'FreeStyleU_DEVM.exe.c'


def dump_bytes(argv: list[str]) -> int:
    """`--bytes <addr> [--len <n>]` — objdump the real instruction bytes."""
    import subprocess

    addr = int(argv[0], 0)
    length = 0x200
    if '--len' in argv:
        length = int(argv[argv.index('--len') + 1], 0)
    out = subprocess.run(
        ['objdump', '-D', '-b', 'binary', '-m', 'i386',
         '--adjust-vma=0x400000',
         '--start-address=%#x' % addr, '--stop-address=%#x' % (addr + length),
         'FreeStyleU_DEVM.exe'],
        capture_output=True, text=True,
    ).stdout
    # Drop objdump's banner; keep the disassembly proper.
    body = out.split('Disassembly of section', 1)[-1]
    print(body.split('\n', 2)[-1])
    return 0


def main(argv: list[str]) -> int:
    if argv and argv[0] == '--bytes':
        return dump_bytes(argv[1:])
    lines = open(PATH, encoding='utf-8', errors='replace').read().split('\n')
    # index of lines that start a function definition (IDA style)
    fn_starts = []
    hdr = re.compile(r'^(?P<ret>[A-Za-z_][\w \*]*)__thiscall (?:(?P<cls>\w+)::)?(?P<name>[\w$@]+)\((?P<args>[^)]*)')
    for i, l in enumerate(lines):
        m = hdr.match(l)
        if m:
            fn_starts.append((i, m))
    fn_line = [i for i, _ in fn_starts]

    import bisect

    for arg in argv:
        pid = int(arg, 0)
        pat = re.compile(r'case 0x%Xu:' % pid)
        print(f'== {arg} ({pid:#x})')
        for i, l in enumerate(lines):
            if not pat.search(l):
                continue
            k = bisect.bisect_right(fn_line, i) - 1
            if k < 0:
                continue
            fl, m = fn_starts[k]
            cls = m.group('cls') or '-'
            # the statement right after the case label
            body = ''
            for j in range(i + 1, min(i + 4, len(lines))):
                s = lines[j].strip()
                if s and s != 'break;':
                    body = s
                    break
            # class hint from the PyClassInformer block above
            hint = ''
            for j in range(i, max(0, i - 80), -1):
                if 'PyClassInformer' in lines[j]:
                    mm = re.search(r'virtual method of (\w+) \(', lines[j])
                    if mm:
                        hint = mm.group(1)
                        break
            print(f'  line {i+1:>7}  {cls}.{m.group("name")} (line {fl+1})'
                  + (f'  [hint: {hint}]' if hint else ''))
            if body:
                print(f'            -> {body[:120]}')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))

# --------------------------------------------------------------------------
# `--bytes`: disassemble a function straight out of the shipped binary.
#
# Reading the IDA listing is not always enough: it types the packet pointer as
# `int *a2` regardless of the real layout, which is how the 6300/6340 friend
# rows were mis-read as 17 bytes for a long time.  `--bytes` runs `objdump` on
# the real `.text` bytes so the copy widths (`push $0x4`, `push $0xF`, …) are
# unambiguous:
#
#   python3 tools/exe_dispatch.py --bytes 0x5FC870 [--len 0x200]
#
# The PE is mapped at 0x400000 and objdump is pointed at the raw file, so the
# addresses line up with the ones in FreeStyleU_DEVM.exe.c.
