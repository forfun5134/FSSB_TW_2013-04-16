#!/usr/bin/env python3
"""Rebuild tools/official_handlers.json from the official JCE sources.

The official dispatchers all use the same shape:

    case <PACKET_NAME> :   Process_<Handler>(pBuffer, usPacketLen);   break;
    case C2S_<NAME>:       Process_<Handler>(pFSClient);              return;

so a packet name can be tied to its handler (and the file that holds the
dispatch) mechanically.  This covers every server process thread --
GameServer, LoginServer, ClubServer, CenterSvr, Nexus -- not just the
GameServer *ProcessPacket.cpp files.

Output: {"client": {name: [file, handler]}, "server": {name: [file, handler]}}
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


def scan(paths):
    out = {}
    for path in paths:
        try:
            lines = open(path, encoding='latin-1', errors='replace').read().splitlines()
        except OSError:
            continue
        base = os.path.basename(path)
        for i, line in enumerate(lines):
            m = CASE_RE.search(line)
            if not m:
                continue
            name = m.group(1)
            if not NAME_RE.match(name):
                continue
            # look at this line and the next few for the handler call
            win = '\n'.join(lines[i:i + 8])
            cm = CALL_RE.search(win)
            if not cm:
                continue
            out.setdefault(name, [base, cm.group(1)])
    return out


def main():
    client = scan(glob.glob(f'{ROOT}/program/client/Current/Source/**/*.cpp',
                            recursive=True))
    server = scan(glob.glob(f'{ROOT}/program/server/FSServer_Ver_0_8/**/*.cpp',
                            recursive=True))
    json.dump({'client': client, 'server': server},
              open(OUT, 'w'), indent=1)
    print(f'client: {len(client)}  server: {len(server)}')


if __name__ == '__main__':
    main()
