#!/usr/bin/env python3
"""Rebuild tools/official_handlers.json from the official JCE sources.

The official dispatchers all use the same shape:

    case <PACKET_NAME> :   Process_<Handler>(pBuffer, usPacketLen);   break;
    case C2S_<NAME>:       Process_<Handler>(pFSClient);              return;

so a packet name can be tied to its handler (and the file that holds the
dispatch) mechanically.  This covers every server process thread --
GameServer, LoginServer, ClubServer, CenterSvr, Nexus -- not just the
GameServer *ProcessPacket.cpp files.

Comments are stripped before matching: the sources carry a lot of
`// case C2S_FS_ENTER_SHOP_REQ: Process_FSEnterShop(...)` dead code, and
treating those as live handlers puts phantom entries in the table (they are
the reason `C2S_FS_*_SHOP_*` and `C2S_FS_CLUBMEMBER_CNT` looked handled).

Two tables are written:

  tools/official_handlers.json       live `case` labels only -- used for
                                     ID -> handler linking
  tools/official_handlers_dead.json  the commented-out labels, kept because
                                     they still tell you a handler *exists*
                                     (the TW exe sends packets the official
                                     build had disabled)

Output shape: {"client": {name: [file, handler]}, "server": {...}}
"""
import glob
import json
import os
import re

ROOT = os.environ.get('FSSB', '/tmp/fssb')
OUT = 'tools/official_handlers.json'

CASE_RE = re.compile(r'case\s+([A-Z][A-Z0-9_]+)\s*:')
# handlers are named Process*, ProcessPGPacket*, ProcessTCPPacket__*, ...
CALL_RE = re.compile(r'\b(Process[A-Za-z0-9_]*)\s*\(')
NAME_RE = re.compile(r'^(?:S2C|C2S|C2H|H2C|C2L|L2C|C2G|G2C|S2H|H2S|C2M|M2C|'
                     r'S2L|L2S|C2R|R2C|C2A|A2C|C2U|U2C|H2U|U2H|G2R|R2G|'
                     r'S2S|S2U|U2S)_')


def strip_comments(text, preserve_len=False):
    """Remove // line comments and /* */ block comments (state machine).

    String literals do not occur in the dispatch tables we scan, so a simple
    scanner is enough; it keeps newlines so line-based scanning still works.

    `preserve_len=True` blanks the comments *in place* instead of deleting
    them, so `strip_comments(src, True)` has the same length as `src` and any
    offset found in the raw text can be reused on the stripped text.  That is
    how `tools/server_sends.py` decides whether a `CPacketComposer` call site
    is real or commented out.
    """
    out = []
    i, n = 0, len(text)
    in_block = False
    while i < n:
        if in_block:
            j = text.find('*/', i)
            if j < 0:                       # unterminated block comment
                chunk = text[i:]
                out.append(''.join(c if c == '\n' else ' ' for c in chunk)
                           if preserve_len else '\n' * chunk.count('\n'))
                break
            chunk = text[i:j]
            out.append(''.join(c if c == '\n' else ' ' for c in chunk)
                       if preserve_len else '\n' * chunk.count('\n'))
            i = j + 2
            in_block = False
            if preserve_len:
                out.append('  ')
        else:
            j = text.find('//', i)
            k = text.find('/*', i)
            if k >= 0 and (j < 0 or k < j):
                out.append(text[i:k])
                in_block = True
                i = k + 2
                if preserve_len:
                    out.append('  ')
            elif j >= 0:
                chunk = text[i:j]
                out.append(chunk)
                e = text.find('\n', j)
                e = n if e < 0 else e
                if preserve_len:
                    out.append(''.join(c if c == '\n' else ' ' for c in text[j:e]))
                    i = e
                else:
                    i = e
            else:
                out.append(text[i:])
                break
    return ''.join(out)


def scan(paths):
    """-> (live, dead): {name: [file, handler]} for each."""
    live, dead = {}, {}
    for path in paths:
        try:
            text = open(path, encoding='latin-1', errors='replace').read()
        except OSError:
            continue
        base = os.path.basename(path)
        raw_lines = text.splitlines()
        live_lines = strip_comments(text).splitlines()
        for i, line in enumerate(live_lines):
            m = CASE_RE.search(line)
            if not m:
                continue
            name = m.group(1)
            if not NAME_RE.match(name):
                continue
            # look at this line and the next few for the handler call
            win = '\n'.join(live_lines[i:i + 8])
            cm = CALL_RE.search(win)
            if not cm:
                continue
            live.setdefault(name, [base, cm.group(1)])
        # dead: a `case` label in the raw text whose line disappears in the
        # cleaned text (strip_comments preserves line count, so indices match)
        for i, line in enumerate(raw_lines):
            m = CASE_RE.search(line)
            if not m or CASE_RE.search(live_lines[i]):
                continue
            name = m.group(1)
            if not NAME_RE.match(name):
                continue
            win = '\n'.join(raw_lines[i:i + 8])
            cm = CALL_RE.search(win)
            if cm:
                dead.setdefault(name, [base, cm.group(1)])
    return live, dead


def main():
    cl, cd = scan(glob.glob(f'{ROOT}/program/client/Current/Source/**/*.cpp',
                            recursive=True))
    sl, sd = scan(glob.glob(f'{ROOT}/program/server/FSServer_Ver_0_8/**/*.cpp',
                            recursive=True))
    json.dump({'client': cl, 'server': sl}, open(OUT, 'w'), indent=1)
    json.dump({'client': cd, 'server': sd},
              open('tools/official_handlers_dead.json', 'w'), indent=1)
    print(f'live   client: {len(cl)}  server: {len(sl)}')
    print(f'dead   client: {len(cd)}  server: {len(sd)}')


if __name__ == '__main__':
    main()
