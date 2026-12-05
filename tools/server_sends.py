#!/usr/bin/env python3
"""Which packets the official game server *actually* composes.

`tools/gen_host_doc.py` 附錄 A claimed to list "以 `CPacketComposer X(...)` 為準"
的實送封包, but it scanned the raw `.cpp` text, so every call site that the
JCE source had **commented out** still counted.  That put eleven names on the
list that the shipped server can never send — and two of them are game-layer
IDs the TypeScript server was about to be told to implement:

    7007 S2C_TURN_START_EVENT_REQ      CFSGameRoom.cpp:4083   (inside `/* */`)
    7041 S2C_QUARTER_END_EVENT_REQ     CFSGameRoom.cpp:6068   (inside `/* */`)

This module re-scans with `extract_official_handlers.strip_comments(...,
preserve_len=True)` so a match offset found in the raw text can be re-tested
against the comment-blanked text at the same offset.  A `CPacketComposer`
construct that survives is a real send; one that does not is dead.

Public API:

    scan()  -> dict name -> list of SendSite(file, line, adds, dead)
    totals() -> dict with live/dead/mixed counts (used by docs + check_docs)

Run directly for a report:

    python3 tools/server_sends.py [-v]
"""
import glob
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import packet_ids  # noqa: E402
import extract_official_handlers as eoh  # noqa: E402

# `CPacketComposer name(ID)` — the constructor names the packet.  The prefix set
# is the same six `gen_host_doc.py` always used, so the appendix keeps its
# historical coverage: besides the plain S2C_/P2P ones the server also
# re-emits a few C2S_ names when it proxies to another process (e.g.
# `CPacketComposer(C2S_...)` inside `CFSRankProcessPacket`).
SEND_RE = re.compile(
    r'CPacketComposer\s+\w+\s*\(\s*'
    r'((?:C2S|S2C|C2H|H2C|H2U|U2H)_[A-Z0-9_]+)\s*\)'
)
ADD_RE = re.compile(r'\.Add\(([^;]+?)\)\s*;')
WINDOW = 1200  # chars after the constructor to look for .Add() calls


def _sources():
    return sorted(glob.glob(
        f'{packet_ids.FSSB}/program/server/FSServer_Ver_0_8/**/*.cpp',
        recursive=True))


def scan():
    """-> {name: [dict(file, line, adds, dead)]}, dead sites included."""
    out = {}
    for path in _sources():
        try:
            raw = open(path, encoding='latin-1', errors='replace').read()
        except OSError:
            continue
        live = eoh.strip_comments(raw, preserve_len=True)
        base = os.path.basename(path)
        for m in SEND_RE.finditer(raw):
            # The constructor itself must survive comment stripping.  Because
            # `live` is the same length as `raw`, we can ask the question at
            # the exact same offset.
            dead = 'CPacketComposer' not in live[m.start():m.start() + 40]
            seg = live[m.start():m.start() + WINDOW] if not dead else \
                raw[m.start():m.start() + WINDOW]
            adds = [a.strip() for a in ADD_RE.findall(seg)][:16]
            out.setdefault(m.group(1), []).append({
                'file': base,
                'line': raw.count('\n', 0, m.start()) + 1,
                'adds': adds,
                'dead': dead,
            })
    return out


def live_names(sends=None):
    sends = scan() if sends is None else sends
    return {n for n, sites in sends.items() if any(not s['dead'] for s in sites)}


def dead_only_names(sends=None):
    """Names that appear in a `CPacketComposer` call **only** while commented."""
    sends = scan() if sends is None else sends
    return {n for n, sites in sends.items() if all(s['dead'] for s in sites)}


def totals(sends=None):
    sends = scan() if sends is None else sends
    live, dead = live_names(sends), dead_only_names(sends)
    return {
        'names': len(sends),
        'live_names': len(live),
        'dead_only_names': len(dead),
        'mixed_names': len({n for n, s in sends.items()
                            if any(x['dead'] for x in s)
                            and any(not x['dead'] for x in s)}),
        'dead_only': sorted(dead),
    }


if __name__ == '__main__':
    verbose = '-v' in sys.argv
    sends = scan()
    t = totals(sends)
    print(f"names with a CPacketComposer site : {t['names']}")
    print(f"  actually sent (live)           : {t['live_names']}")
    print(f"  only commented out (dead)      : {t['dead_only_names']}")
    print(f"  both live and dead site        : {t['mixed_names']}")
    print('\ndead-only names:')
    defs = dict(packet_ids.load()['core_defs'])
    for n in t['dead_only']:
        pid = defs.get(n, '?')
        sites = ', '.join(f"{s['file']}:{s['line']}" for s in sends[n])
        print(f'  {pid:>6} {n:<34} {sites}')
    if verbose:
        print('\nlive sends:')
        for n in sorted(live_names(sends), key=lambda k: (defs.get(k, 10**9), k)):
            sites = '; '.join(f"{s['file']}:{s['line']}" for s in sends[n]
                              if not s['dead'])
            print(f'  {defs.get(n, "?"):>6} {n:<34} {sites}')
