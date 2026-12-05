#!/usr/bin/env python3
"""Cross-check every packet ID against official headers, exe dispatch and the
extracted struct tables, and print a coverage report.

All numbers come from tools/packet_ids.py, the same module gen_reference.py and
gen_ts_ids.py use, so this audit always agrees with docs/packet_reference.md.

Usage: python3 tools/audit_packets.py [--json]
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import packet_ids  # noqa: E402  (shared ID union / handler tables)
import gen_reference  # noqa: E402  (same payload rule as the generated table)

payload_row = gen_reference.payload_row


def load(name):
    p = os.path.join(HERE, name)
    return json.load(open(p)) if os.path.exists(p) else {}


def main():
    _T = packet_ids.load()
    ids = _T['ids']
    name_of = _T['name_of']
    id2srv = _T['id2srv']
    id2cli = _T['id2cli']
    id2srv_dead = _T['id2srv_dead']
    id2cli_dead = _T['id2cli_dead']
    id2dec_full = _T['id2dec_full']
    master = _T['master']
    structs = load('structs2.json')

    def has_payload(i):
        """Does this ID get a payload cell in docs/packet_reference.md?

        Uses exactly the table's own path (payload_row -> fields), so the
        audit count and the generated table can never disagree: the table
        parses with the *parsing side's* handler, resolving a handler's
        overload by `(file, max(reads))` and dropping pointer/`m_` members.
        """
        return bool(payload_row(i))

    rows = []
    for i in sorted(ids):
        m = master.get(str(i), {})
        rows.append(dict(
            id=i,
            name=', '.join(sorted(name_of.get(i, [])))
                 or m.get('server') or m.get('client') or '?',
            official=sorted(name_of.get(i, [])),
            dir=m.get('dir') or '?',
            srv_handler=f'{id2srv[i][0]} ({id2srv[i][1]})' if i in id2srv else '',
            cli_handler=f'{id2cli[i][0]} ({id2cli[i][1]})' if i in id2cli else '',
            srv_dead=f'{id2srv_dead[i][0]} ({id2srv_dead[i][1]})'
                     if i in id2srv_dead else '',
            cli_dead=f'{id2cli_dead[i][0]} ({id2cli_dead[i][1]})'
                     if i in id2cli_dead else '',
            dec='; '.join(id2dec_full.get(i, [])),
            payload='Y' if has_payload(i) else '',
        ))

    def n(pred):
        return sum(1 for r in rows if pred(r))

    print(f'total ids: {len(rows)}')
    print(f'  official name        : {n(lambda r: r["official"])}')
    print(f'  official srv handler : {n(lambda r: r["srv_handler"])}')
    print(f'  official cli handler : {n(lambda r: r["cli_handler"])}')
    print(f'  disabled-only handler: {n(lambda r: not (r["srv_handler"] or r["cli_handler"]) and (r["srv_dead"] or r["cli_dead"]))}')
    print(f'  exe dispatch         : {n(lambda r: r["dec"])}')
    print(f'  struct payload       : {n(lambda r: r["payload"])}')
    print()
    print('--- ids with NO official name ---')
    for r in rows:
        if not r['official']:
            print(f'  {r["id"]:6d}  master={r["name"]!r} dec={r["dec"][:60]}')
    print()
    print('--- ids with official name but NO handler and NO dispatch ---')
    for r in rows:
        if r['official'] and not (r['srv_handler'] or r['cli_handler'] or r['dec']):
            print(f'  {r["id"]:6d}  {r["name"]}')

    if '--json' in sys.argv:
        out = os.path.join(HERE, 'audit_packets.json')
        json.dump(rows, open(out, 'w'), ensure_ascii=False, indent=1)
        print(f'\nwrote {out}')


if __name__ == '__main__':
    main()
