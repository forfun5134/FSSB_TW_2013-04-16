#!/usr/bin/env python3
"""Cross-check every packet ID against official headers, exe dispatch and the
extracted struct tables, and print a coverage report.

Usage: python3 tools/audit_packets.py [--json out.json]
"""
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
FSSB = os.environ.get('FSSB', '/tmp/fssb')

HDR_SERVER = os.path.join(
    FSSB, 'program/server/FSServer_Ver_0_8/GameServer/FSGameCommon.h')
HDR_CLIENT = os.path.join(
    FSSB, 'program/client/Current/Source/GameEx/PacketDef.h')


def parse_defines(path):
    """name -> id from '#define NAME <int>' lines."""
    out = {}
    if not os.path.exists(path):
        return out
    pat = re.compile(r'^#define\s+([A-Z0-9_]+)\s+(\d+)\s*$')
    for line in open(path, encoding='utf-8', errors='replace'):
        m = pat.match(line.strip())
        if m:
            out[m.group(1)] = int(m.group(2))
    return out


def load(name):
    p = os.path.join(HERE, name)
    return json.load(open(p)) if os.path.exists(p) else {}


def main():
    srv_def = parse_defines(HDR_SERVER)
    cli_def = parse_defines(HDR_CLIENT)
    official = load('official_handlers.json')
    master = load('master_table.json')
    dispatch = load('dispatch_map.json')
    game_disp = load('game_dispatch.json')
    pindex = load('packet_index.json')
    structs = load('structs2.json')

    # id -> official name(s)
    id2name = {}
    for name, i in srv_def.items():
        id2name.setdefault(i, {})[name] = 'server'
    for name, i in cli_def.items():
        id2name.setdefault(i, {})[name] = 'client'

    # id -> official handler
    id2srv = {}
    id2cli = {}
    for name, (fname, func) in official.get('server', {}).items():
        i = srv_def.get(name)
        if i is not None:
            id2srv[i] = f'{func} ({fname})'
    for name, (fname, func) in official.get('client', {}).items():
        i = cli_def.get(name)
        if i is not None:
            id2cli[i] = f'{func} ({fname})'

    # exe dispatch (all dispatchers)
    id2dec = {}
    for disp, cases in dispatch.items():
        for k, v in cases.items():
            try:
                i = int(k)
            except ValueError:
                continue
            h = v.get('handlers') or []
            if v.get('goto'):
                h = h + [f"goto:{v['goto']}"]
            id2dec.setdefault(i, []).append(f'{disp}:{",".join(h)}')
    for k, v in game_disp.items():
        try:
            i = int(k)
        except ValueError:
            continue
        id2dec.setdefault(i, []).append('game:' + ','.join(v))

    rows = []
    all_ids = set()
    for x in list(master) + list(id2name) + list(id2dec):
        try:
            all_ids.add(int(x))
        except (TypeError, ValueError):
            pass
    for i in sorted(all_ids):
        names = id2name.get(i, {})
        name = ','.join(sorted(names)) or (master.get(str(i), {}).get('server')
                                           or master.get(str(i), {}).get('client')
                                           or '')
        m = master.get(str(i), {})
        rows.append(dict(
            id=i, name=name or '?',
            official=sorted(names.keys()),
            dir=(m.get('dir') or ('C->S' if any(n.startswith('C2S') for n in names)
                                  else 'S->C' if any(n.startswith('S2C') for n in names)
                                  else '?')),
            srv_handler=id2srv.get(i, m.get('srv_handler') or ''),
            cli_handler=id2cli.get(i, m.get('cli_handler') or ''),
            dec='; '.join(id2dec.get(i, [])),
            payload='Y' if (str(i) in structs or i in structs) else '',
        ))

    # coverage summary
    def n(pred):
        return sum(1 for r in rows if pred(r))

    print(f'total ids: {len(rows)}')
    print(f'  official name        : {n(lambda r: r["official"])}')
    print(f'  official srv handler : {n(lambda r: r["srv_handler"])}')
    print(f'  official cli handler : {n(lambda r: r["cli_handler"])}')
    print(f'  exe dispatch         : {n(lambda r: r["dec"])}')
    print(f'  struct payload       : {n(lambda r: r["payload"])}')
    print()
    print('--- ids with NO official name ---')
    for r in rows:
        if not r['official']:
            print(f'  {r["id"]:6d}  master={r["name"]!r} dec={r["dec"][:60]}')
    print()
    print('--- ids with official name but NO srv+cli handler and NO dispatch ---')
    for r in rows:
        if r['official'] and not (r['srv_handler'] or r['cli_handler'] or r['dec']):
            print(f'  {r["id"]:6d}  {r["name"]}')
    print()
    print('--- master ids missing from official headers ---')
    for r in rows:
        if str(r['id']) in master and not r['official']:
            print(f'  {r["id"]:6d}  {r["name"]}')

    if '--json' in sys.argv:
        out = os.path.join(HERE, 'audit_packets.json')
        json.dump(rows, open(out, 'w'), ensure_ascii=False, indent=1)
        print(f'\nwrote {out}')


if __name__ == '__main__':
    main()
