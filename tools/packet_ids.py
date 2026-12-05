#!/usr/bin/env python3
"""Shared packet-ID union for the docs and the TypeScript server.

Both `tools/gen_reference.py` (docs/packet_reference.md) and
`tools/gen_ts_ids.py` (server_ts/src/ids.ts) must agree on *which* IDs exist
and what they are called, so the union lives here.

Sources, in merge order:

  1. official client `GameEx/PacketDef.h` + server `GameServer/FSGameCommon.h`
     `#define`s whose name carries a packet prefix (C2S_/S2C_/C2H_/H2C_/...);
  2. `official_handlers.json` — official `case <NAME>: Process_*(...)` tables,
     which turn a packet *name* into the handler that parses it;
  3. `master_table.json` — the cross-checked ID/name table;
  4. the exe dispatchers: `dispatch_map.json` (2 original), `game_dispatch.json`
     (`sub_A28430`) and `dispatch_map_full.json` (all 11 verified dispatchers).

`Nexus/NexusCommon.h` is loaded **only for the 32xxx range**.  The rest of that
header re-uses the 1xxx–5xxx numbers with a completely different meaning
(`docs/id_conflicts.md`), so importing it wholesale would corrupt the union.
"""
import json
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(ROOT)
TOOLS = os.path.join(ROOT, 'tools')
FSSB = os.environ.get('FSSB', '/tmp/fssb')

# Every `X2Y_` direction prefix that actually appears in the authoritative
# headers.  C2U/U2C (9001/9002) and G2R/R2G (10001-10006, the ranking svr
# hop) were missing here at first, which silently dropped 8 real packet IDs
# even though `master_table.json` already carried them.
PKT_PREFIX = ('C2S', 'S2C', 'C2H', 'H2C', 'C2L', 'L2C', 'C2G', 'G2C',
              'S2H', 'H2S', 'C2M', 'M2C', 'S2L', 'L2S', 'C2R', 'R2C',
              'C2A', 'A2C', 'S2S', 'S2U', 'U2S', 'H2U', 'U2H',
              'C2U', 'U2C', 'G2R', 'R2G', 'S2W', 'W2S')


def is_pkt(name):
    return name.startswith(PKT_PREFIX)


def load_defs(path):
    """`#define NAME <int>` at the start of a line (skips `//#define`)."""
    out = {}
    if not os.path.exists(path):
        return out
    for n, v in re.findall(r'(?m)^[ \t]*#define\s+([A-Za-z0-9_]+)\s+(\d+)',
                           open(path, encoding='latin-1').read()):
        out[n] = int(v)
    return out


def _read_json(name, default):
    try:
        return json.load(open(os.path.join(TOOLS, name)))
    except (OSError, ValueError):
        return default


def _dec_index(dispatch, tag=''):
    """{id: ['<disp>:<handlers>', ...]} — handlers joined with ','."""
    out = {}
    for disp, cases in dispatch.items():
        for k, v in cases.items():
            try:
                i = int(k)
            except (TypeError, ValueError):
                continue
            h = list(v.get('handlers') or [])
            if v.get('goto'):
                h.append(f'goto:{v["goto"]}')
            out.setdefault(i, []).append(f'{tag}{disp}:{",".join(h)}')
    return out


def load():
    """Return the shared tables.  See the module docstring for the sources."""
    official = _read_json('official_handlers.json', {'client': {}, 'server': {}})
    master = _read_json('master_table.json', {})
    dispatch = _read_json('dispatch_map.json', {})
    game_disp = _read_json('game_dispatch.json', {})
    dispatch_full = _read_json('dispatch_map_full.json', {})

    defs = {}
    defs.update(load_defs(f'{FSSB}/program/client/Current/Source/GameEx/PacketDef.h'))
    defs.update(load_defs(f'{FSSB}/program/server/FSServer_Ver_0_8/GameServer/FSGameCommon.h'))
    defs = {n: i for n, i in defs.items() if is_pkt(n)}

    # Snapshot of the authoritative naming before the Nexus/LoginServer
    # additions: `nexus_defs` and `login_only` below index into this, so a
    # consumer can rebuild "what the main headers say" without guessing.
    core_defs = dict(defs)

    name_of = {}
    for n, i in defs.items():
        name_of.setdefault(i, []).append(n)

    # Nexus 32xxx only (see module docstring).
    nexus = {n: i for n, i in
             load_defs(f'{FSSB}/program/server/FSServer_Ver_0_8/Nexus/NexusCommon.h').items()
             if is_pkt(n)}
    for n, i in nexus.items():
        if 32100 <= i < 32200:
            name_of.setdefault(i, []).append(n)
            defs[n] = i

    # LoginServer registers the *same* IDs under its own names (8036/8040,
    # 6011/6012, 6201, 8100-8105, ...).  gen_host_doc.py already loads this
    # header for the same reason.  It is used ONLY to resolve handler names to
    # IDs -- never for naming -- because it does collide with the main headers
    # (6020 is C2S_TEAM_CHANGE_REQ in FSGameCommon.h but
    # C2S_FS_CLUBMEMBER_CNT here).  See docs/id_conflicts.md §3.3.
    extra_defs = {n: i for n, i in
                  load_defs(f'{FSSB}/program/server/FSServer_Ver_0_8/LoginServer/FSLoginCommon.h').items()
                  if is_pkt(n)}

    # Names in FSLoginCommon.h whose ID is not claimed by the main headers are
    # genuine packets of the TW build that only the LoginServer side names
    # (5201, 6021, 6202-6204, 8100-8105).  They join the union under their own
    # names; the colliding ones (8036/8040/6011/6012/6201/6020/6081/6082) do
    # not, so the main naming stays authoritative.
    login_only = {}
    for n, i in extra_defs.items():
        if i in name_of:
            continue
        name_of.setdefault(i, []).append(n)
        defs[n] = i
        login_only[i] = n

    def resolve(name):
        if name in defs:
            return defs[name]
        return extra_defs.get(name)

    id2srv = {}       # id -> (handler, file)
    id2cli = {}
    for name, (fname, func) in official.get('server', {}).items():
        i = resolve(name)
        if i is not None:
            id2srv.setdefault(i, (func, fname))
    for name, (fname, func) in official.get('client', {}).items():
        i = resolve(name)
        if i is not None:
            id2cli.setdefault(i, (func, fname))

    # Commented-out `case` labels: the handler function still exists, it is
    # just not wired into the official dispatcher (the TW exe may still send
    # the packet).  Shown as a fallback in the docs, never used for linking.
    dead = _read_json('official_handlers_dead.json', {'client': {}, 'server': {}})
    id2srv_dead, id2cli_dead = {}, {}
    for name, (fname, func) in dead.get('server', {}).items():
        i = resolve(name)
        if i is not None:
            id2srv_dead.setdefault(i, (func, fname))
    for name, (fname, func) in dead.get('client', {}).items():
        i = resolve(name)
        if i is not None:
            id2cli_dead.setdefault(i, (func, fname))

    id2dec = _dec_index(dispatch)
    for k, v in game_disp.items():
        try:
            i = int(k)
        except (TypeError, ValueError):
            continue
        id2dec.setdefault(i, []).append('game:' + ','.join(v))
    id2dec_full = _dec_index(dispatch_full)

    # The union deliberately stays on the *original* 2-dispatcher map plus the
    # game dispatcher: `dispatch_map_full.json` covers 521 ids, and folding all
    # of them in would absorb ids that are not official packet ids (the full
    # map is still used for the per-id dispatch column).  See the note in
    # gen_reference.py.
    ids = set()
    for x in list(master) + list(name_of) + list(id2dec):
        try:
            ids.add(int(x))
        except (TypeError, ValueError):
            pass
    # C->S-only members of the Nexus 32xxx family: the exe composes them but
    # never dispatches them, so they would otherwise be missing from the index.
    for i in (32101, 32103, 32104, 32105, 32107, 32109, 32111, 32113, 32115,
              32117):
        ids.add(i)

    return {
        'ids': ids,
        'defs': defs,
        'core_defs': core_defs,
        'nexus_defs': nexus,
        'extra_defs': extra_defs,
        'login_only': login_only,
        'name_of': name_of,
        'id2srv': id2srv,
        'id2cli': id2cli,
        'id2srv_dead': id2srv_dead,
        'id2cli_dead': id2cli_dead,
        'id2dec': id2dec,
        'id2dec_full': id2dec_full,
        'master': master,
        'official': official,
        'official_dead': dead,
    }


if __name__ == '__main__':
    t = load()
    print('ids:', len(t['ids']))
    print('named:', sum(1 for i in t['ids'] if t['name_of'].get(i)))
    print('32xxx:', sorted(i for i in t['ids'] if 32100 <= i < 32200))
