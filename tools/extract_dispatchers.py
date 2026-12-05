#!/usr/bin/env python3
"""Extract the complete packet-id -> handler map from every exe dispatcher.

Unlike extract_all.py (which only covered 0xA4BE60 / 0xA60CD0), this walks all
known InterfaceLayer/LogicLayer dispatchers and records three handler forms:

  * direct calls            sub_A4E430(...)
  * vtable slots            ((void (__thiscall *)(...))(*this)[56])(...)
  * goto labels             goto LABEL_133;   (resolved to the label body)

The arithmetic game dispatcher sub_A28430 is merged from game_dispatch.json
(keys may be ints or ('>=', n) tuples for range cases).

Output: tools/dispatch_map_full.json  { "0xADDR": { "id": {handlers, goto, via} } }

This is a *superset* of tools/dispatch_map.json (which stays at the two
original dispatchers so downstream generators do not shift).  Case ids that are
not official packet ids are kept here but filtered out when rendering docs.
"""
import json
import re

SRC = 'FreeStyleU_DEVM.exe.c'

# Real packet dispatchers.  Two candidates are deliberately excluded:
#   0x5F5FD0  numeric avatar/slot mapper (10010 -> 1), not a packet switch;
#   0xA25300  CLogicLayer_Game::sub_A25300(this, u16, char*) — 3-arg, cases are
#             small internal event codes (0..241), not packet IDs.
# Every kept entry has the packet-dispatch signature
# (this, unsigned __int16 id, <ptr> data, unsigned __int16 size).
DISPATCHERS = [
    0xA4BE60,   # host game actions
    0xA60CD0,   # main client packet switch
    0x6F4690,   # CInterfaceLayer_Lobby
    0x642EC0,   # CInterfaceLayer_ClubLobby
    0xA28430,   # game layer (arithmetic switch)
    0xA25300,   # CLogicLayer_Game: 1001-1300 + 65xx/66xx (offset switches)
    0x80D250,   # CInterfaceLayer_Room
    0x5EB290,   # CInterfaceLayer base (room/lobby UI)
    0x5ECE70,   # room/lobby UI layer
    0x856660,   # CInterfaceLayer_SkillShop
    0x75C0F0,   # CInterfaceLayer_MySkillShop
]

lines = open(SRC, 'r', errors='replace').read().splitlines()
func_re = re.compile(r'^//----- \(([0-9A-Fa-f]+)\) -+')
funcs = []
cur = None
for i, l in enumerate(lines, 1):
    m = func_re.match(l)
    if m:
        if cur:
            cur['end'] = i - 1
            funcs.append(cur)
        cur = {'addr': int(m.group(1), 16), 'start': i, 'end': None, 'name': '?'}
    elif cur is not None and cur['name'] == '?':
        s = l.strip()
        if s and not s.startswith('//') and not s.startswith('#'):
            dm = re.match(
                r'^(?:[A-Za-z_][\w:<>~* ]*?)\s+'
                r'(__thiscall\s+|__cdecl\s+|__stdcall\s+|__fastcall\s+)?(\w+)\s*\(',
                s)
            cur['name'] = (dm.group(2) if dm else
                           (s.split('(')[0].split()[-1] if s.split('(')[0].split() else s))
if cur:
    cur['end'] = len(lines)
    funcs.append(cur)
idx = {f['addr']: f for f in funcs}

CASE_RE = re.compile(r'^case\s+((?:0[xX][0-9A-Fa-f]+|\d+)[uUlL]*)\s*:')
GOTO_RE = re.compile(r'^goto\s+(LABEL_\d+)\s*;')
LABEL_RE = re.compile(r'^(LABEL_\d+)\s*:')
CALL_RE = re.compile(r'\b((?:sub_[0-9A-Fa-f]+|unknown_libname_\d+))\s*\(')
VTBL_RE = re.compile(r'\(\*this\)\s*\[\s*(\d+)\s*\]\)\s*\(')
VTBL_OFF_RE = re.compile(r'\(\*\w+\s*\+\s*(\d+)\)\s*\)')
SWITCH_RE = re.compile(r'\bswitch\s*\(\s*(\w+)\s*\)')
SUB_RE = re.compile(r'\b(\w+)\s*-=\s*(\d+)\s*;')
UI_RE = re.compile(r'\bUI\s*\(\s*(LABEL_\d+)\s*\)')


def parse_switch(a):
    """Walk a dispatcher, tracking `v -= base` offsets before each switch.

    Several exe dispatchers (notably CLogicLayer_Game::sub_A25300) switch on
    `id - base` rather than on the raw packet id, so the offset has to be
    reapplied to every case value.
    """
    f = idx[a]
    body = lines[f['start']:f['end']]
    out = {}
    label_bodies = {}
    state = {'group': [], 'pending': [], 'gotos': [], 'label': None}
    pending_sub = None      # (var, base) awaiting the next switch
    offset = 0

    def commit():
        g = state['group']
        if g:
            for c in g:
                e = out.setdefault(c, {'handlers': [], 'goto': None})
                for h in state['pending']:
                    if h not in e['handlers']:
                        e['handlers'].append(h)
                if state['gotos']:
                    e['goto'] = state['gotos'][-1]
        state['group'] = []
        state['pending'] = []
        state['gotos'] = []

    handler_rxs = ((CALL_RE, ''), (VTBL_RE, 'vtbl['),
                   (VTBL_OFF_RE, 'vtbl+'), (UI_RE, 'ui:'))

    for l in body:
        s = l.strip()
        lm = LABEL_RE.match(s)
        if lm:
            commit()
            state['label'] = lm.group(1)
            label_bodies.setdefault(state['label'], [])
            continue
        sm = SWITCH_RE.search(s)
        if sm:
            commit()
            state['label'] = None
            offset = pending_sub[1] if (pending_sub and
                                        pending_sub[0] == sm.group(1)) else 0
            pending_sub = None
            continue
        pm = SUB_RE.search(s)
        if pm:
            pending_sub = (pm.group(1), int(pm.group(2)))
            continue
        m = CASE_RE.match(s)
        if m:
            if state['pending'] or state['gotos']:
                commit()
            state['label'] = None
            state['group'].append(int(m.group(1).rstrip('uUlL'), 0) + offset)
            continue
        if s.startswith('default:'):
            commit()
            state['label'] = None
            continue
        if state['label'] is not None:
            for rx, tag in handler_rxs:
                cm = rx.search(s)
                if cm and 'goto' not in s:
                    h = (tag + cm.group(1)) if tag else cm.group(1)
                    label_bodies[state['label']].append(h)
            continue
        if state['group']:
            for rx, tag in handler_rxs:
                cm = rx.search(s)
                if cm and 'goto' not in s:
                    h = (tag + cm.group(1)) if tag else cm.group(1)
                    if h not in state['pending']:
                        state['pending'].append(h)
            g = GOTO_RE.match(s)
            if g:
                state['gotos'].append(g.group(1))
    commit()
    for k, v in out.items():
        if v['goto'] and not v['handlers']:
            v['handlers'] = label_bodies.get(v['goto'], [])
            v['via'] = v['goto']
    return out


def augment_a25300(out):
    """sub_A25300 also has bare `if (v32 == N)` handlers outside the switches.

      if (v32 == 20006)  sub_A27F70(v33, a3);
      else if (v32 == 20005) sub_A27E80(v33, a3);
      else if (v32 == 1300)  vtbl call (*v33 + 244)
    """
    f = idx[0xA25300]
    txt = '\n'.join(lines[f['start']:f['end']])

    def set_h(cid, h):
        e = out.setdefault(cid, {'handlers': [], 'goto': None})
        if h and h not in e['handlers']:
            e['handlers'].append(h)

    # allow an optional `{` ... `}` block between the test and the call
    for m in re.finditer(
            r'(?:if|else\s+if)\s*\(\s*v32\s*==\s*(\d+)\s*\)\s*'
            r'(?:\r?\n\s*\{\s*)?\r?\n\s*(sub_[0-9A-Fa-f]+)\s*\(', txt):
        set_h(int(m.group(1)), m.group(2))
    for m in re.finditer(
            r'(?:if|else\s+if)\s*\(\s*v32\s*==\s*(\d+)\s*\)', txt):
        tail = txt[m.end():m.end() + 200]
        vm = re.search(r'\(\*\w+\s*\+\s*(\d+)\)', tail)
        if vm:
            set_h(int(m.group(1)), f'vtbl+{vm.group(1)}')
    return out


def augment_a60cd0(out):
    """The main switch also has if/else-if chains and a LABEL_133 fallback."""
    f = idx[0xA60CD0]
    txt = '\n'.join(lines[f['start']:f['end']])

    def set_h(cid, h, via=None):
        e = out.setdefault(cid, {'handlers': [], 'goto': None})
        if h and h not in e['handlers']:
            e['handlers'].append(h)
        if via:
            e['goto'] = via
            e['via'] = via

    for m in re.finditer(
            r'if\s*\(\s*\(unsigned\s+__int16\)\s*v8\s*==\s*(\d+)\s*\)\s*\n'
            r'\s*\{\s*\n\s*(sub_[0-9A-Fa-f]+)\s*\(', txt):
        set_h(int(m.group(1)), m.group(2))
    for m in re.finditer(
            r'else\s+if\s*\(\s*\(unsigned\s+__int16\)\s*v8\s*==\s*(\d+)\s*\)\s*\n'
            r'\s*\{\s*\n\s*(sub_[0-9A-Fa-f]+)\s*\(', txt):
        set_h(int(m.group(1)), m.group(2))
    for m in re.finditer(
            r'if\s*\(\s*\(unsigned\s+__int16\)\s*v8\s*==\s*(\d+)\s*\)\s*\n?'
            r'\s*goto\s+(LABEL_\d+)\s*;', txt):
        set_h(int(m.group(1)), None, m.group(2))
    for cid in (4010, 4006, 3506, 3513, 3514, 3515, 3016, 3017, 3018, 3019,
                3020, 3021, 3022, 3023, 3024, 3025, 3026, 3027, 3028, 3029,
                3030, 3031, 3032, 3033, 3034, 3035, 3036, 3037, 3038, 3039,
                3040, 1501, 1502, 1503, 3012, 12002, 9450, 9989, 9990, 9991):
        set_h(cid, None, 'LABEL_133')
    set_h(1032, 'sub_A71E80')
    set_h(1024, 'sub_A71AC0')
    set_h(1004, None, 'LABEL_133')
    return out


def main():
    result = {}
    for a in DISPATCHERS:
        if a not in idx:
            print(f'{a:#x} NOT FOUND')
            continue
        r = parse_switch(a)
        if a == 0xA60CD0:
            r = augment_a60cd0(r)
        if a == 0xA25300:
            r = augment_a25300(r)
        result[hex(a)] = {str(k): v for k, v in r.items()}

    # merge the arithmetic game dispatcher
    try:
        gd = json.load(open('tools/game_dispatch.json'))
    except (OSError, ValueError):
        gd = {}
    merged = result.setdefault(hex(0xA28430), {})
    for k, hs in gd.items():
        if isinstance(k, str) and k.startswith('('):
            continue
        try:
            cid = int(k)
        except (TypeError, ValueError):
            continue
        e = merged.setdefault(str(cid), {'handlers': [], 'goto': None})
        for h in hs:
            if h not in e['handlers']:
                e['handlers'].append(h)

    json.dump(result, open('tools/dispatch_map_full.json', 'w'), indent=1)
    all_ids = set()
    for disp, cases in result.items():
        pos = sorted(int(x) for x in cases if int(x) >= 0)
        withh = [x for x in pos if cases[str(x)]['handlers']]
        all_ids |= set(pos)
        print(f'{disp} {idx.get(int(disp, 16), {}).get("name", "?"):32s} '
              f'cases={len(pos):4d} withhandler={len(withh):4d}')
    print(f'total distinct ids = {len(all_ids)}')


if __name__ == '__main__':
    main()
