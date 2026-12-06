#!/usr/bin/env python3
import sys, json, re
from collections import defaultdict
import os as _os
HERE = _os.path.dirname(_os.path.abspath(__file__))

sys.path.insert(0, HERE)
from cparse import FUNCS, BODIES, ADDR2IDX, parse_locals, find_calls, eval_len_expr, eval_stack_expr, parse_int
from switchwalk import extract_dispatcher

with open(_os.path.join(HERE, 'vtables.json')) as f:
    VTABLES = json.load(f)
with open(_os.path.join(HERE, 'xrefs.json')) as f:
    XREFS = json.load(f)

def fn_label(idx):
    fn = FUNCS[idx]
    sig = re.sub(r'// \[PyClassInformer\][^\n]*', '', fn['sig']).strip()
    m = re.search(r'([A-Za-z_][A-Za-z0-9_:]*::[A-Za-z0-9_~]+)\s*\(', sig)
    if m and 'possible_ctor_or_dtor' not in m.group(1) and 'unknown_libname' not in m.group(1):
        return f"{m.group(1)} [{fn['addr']}]"
    m2 = re.search(r'(sub_[0-9A-Fa-f]+)\s*\(', sig)
    return f"{m2.group(1) if m2 else fn['addr']} [{fn['addr']}]"

# Map class rtti -> primary vtable (offset == 0)
cls_vt = {}
for vt in VTABLES:
    if vt['offset'] == 0:
        m = re.match(r'\.\?AV(.+?)@@', vt['rtti'])
        if m:
            cls_vt[m.group(1)] = vt

# Find all CInterfaceLayer* classes and their slot 43
tcp_dispatchers = []  # (owner_cls, addr)
for cname, vt in sorted(cls_vt.items()):
    if (cname == 'CInterfaceLayer' or cname.startswith('CInterfaceLayer_') or cname.startswith('CInterfacePopup')) and len(vt['entries']) > 43:
        addr = int(vt['entries'][43], 16)
        if f"{addr:08X}" in ADDR2IDX:
            tcp_dispatchers.append((cname, f"{addr:08X}"))

# Also global dispatchers
extra_tcp = [('CInterfaceLayer_Global', '005ECE70'),
             ('CLogicLayer_Game_TCP', '00A28430'),
             ('CLogicLayer_VSLobby_TCP', '00A60CD0'),
             ('CObserverSystem_TCP', '00B0B290')]
seen = set()
for o, a in extra_tcp:
    if a not in seen:
        tcp_dispatchers.append((o, a)); seen.add(a)

tcp_s2c = defaultdict(list)  # pkt -> list of {dispatcher, owner, handler_addr, handler_idx, stmt}
unresolved_tcp = []
forwarders_tcp = []
for owner, addr in tcp_dispatchers:
    idx = ADDR2IDX[addr]
    res, pre = extract_dispatcher(BODIES[idx])
    vt = cls_vt.get(owner)
    # fallback base class vtable for virtual resolution
    base_vt = cls_vt.get('CInterfaceLayer') if owner.startswith('CInterface') else (cls_vt.get('CLogicLayer_GamePlayGround') if owner == 'CLogicLayer_Game_TCP' else cls_vt.get('CLogicLayer_Game'))
    for k, actions in res.items():
        if not isinstance(k, int):
            if all(all(c.startswith('FWD_') or (owner == 'CLogicLayer_VSLobby_TCP' and c == 'vtable[43]') for c in a['calls']) for a in actions if a['calls']):
                forwarders_tcp.append((owner, addr, k, [a['stmt'] for a in actions[:2]]))
            else:
                unresolved_tcp.append((owner, addr, k, [a['stmt'] for a in actions[:3]]))
            continue
        for a in actions:
            for c in a['calls']:
                if c.startswith('FWD_'):
                    continue  # base-class forwarder (already scanned directly)
                if c.startswith('SUB_'):
                    h_addr = c[4:].upper().zfill(8)
                    if h_addr in ADDR2IDX:
                        tcp_s2c[k].append({'owner': owner, 'dispatcher': addr, 'handler': h_addr, 'stmt': a['stmt']})
                elif c.startswith('vtable['):
                    slot = int(c[7:-1])
                    target = None
                    if vt and slot < len(vt['entries']):
                        target = int(vt['entries'][slot], 16)
                    elif base_vt and slot < len(base_vt['entries']):
                        target = int(base_vt['entries'][slot], 16)
                    if target:
                        tcp_s2c[k].append({'owner': owner, 'dispatcher': addr, 'handler': f"{target:08X}", 'stmt': a['stmt'], 'via': c})
                    else:
                        tcp_s2c[k].append({'owner': owner, 'dispatcher': addr, 'handler': None, 'stmt': a['stmt'], 'via': c})

# TCP C->S send sites
tcp_c2s_sites = []
for idx, body in enumerate(BODIES):
    locs = None
    for pos, cname, args, lstart in find_calls(body, ('sub_C6E600', 'sub_C6E8E0')):
        if len(args) < 3: continue
        if locs is None: locs = parse_locals(body)
        pid_raw, len_raw, buf_raw = args[0], args[1], args[2]
        pid = parse_int(pid_raw)
        blen = eval_len_expr(len_raw, locs)
        buf_base = eval_stack_expr(buf_raw, locs)
        tcp_c2s_sites.append({
            'fn_idx': idx, 'fn_addr': FUNCS[idx]['addr'], 'fn': fn_label(idx),
            'channel': 'observer' if cname == 'sub_C6E8E0' else 'main',
            'pid': pid, 'pid_raw': pid_raw,
            'len': blen, 'len_raw': len_raw,
            'buf': buf_raw, 'buf_ebp': buf_base,
            'call_pos': pos
        })

# P2P dispatchers
p2p_dispatchers = [
    ('CLogicLayer_Host_C2H', 'CLogicLayer_Host', '00A4BE60'),
    ('CLogicLayer_Game_H2C', 'CLogicLayer_Game', '00A25300'),
    ('CLogicLayer_GamePlayGround_H2C', 'CLogicLayer_GamePlayGround', '00979E30'),
    ('CLogicLayer_GamePractice_H2C', 'CLogicLayer_GamePractice', '00989D30'),
]
p2c_handlers = defaultdict(list)
unresolved_p2p = []
for name, cname, addr in p2p_dispatchers:
    idx = ADDR2IDX[addr]
    res, pre = extract_dispatcher(BODIES[idx])
    vt = cls_vt.get(cname)
    base_vt = cls_vt.get('CLogicLayer_Game')
    for k, actions in res.items():
        if not isinstance(k, int):
            unresolved_p2p.append((name, addr, k))
            continue
        for a in actions:
            for c in a['calls']:
                if c.startswith('SUB_'):
                    h_addr = c[4:].upper().zfill(8)
                    if h_addr in ADDR2IDX:
                        p2c_handlers[(name.split('_')[-1], k)].append({'owner': name, 'dispatcher': addr, 'handler': h_addr, 'stmt': a['stmt']})
                elif c.startswith('vtable['):
                    slot = int(c[7:-1])
                    target = None
                    src_cls = cname
                    if vt and slot < len(vt['entries']):
                        target = int(vt['entries'][slot], 16)
                    elif base_vt and slot < len(base_vt['entries']):
                        target = int(base_vt['entries'][slot], 16)
                        src_cls = 'CLogicLayer_Game'
                    if target:
                        p2c_handlers[(name.split('_')[-1], k)].append({'owner': name, 'dispatcher': addr, 'handler': f"{target:08X}", 'stmt': a['stmt'], 'via': f"{src_cls}:{c}"})

# P2P send sites: find composer constructions
p2p_c2s_sites = []
for idx, body in enumerate(BODIES):
    locs = None
    for pos, cname, args, lstart in find_calls(body, ('CPacketComposer::possible_ctor_or_dtor_0', 'sub_C6F480')):
        if len(args) < 2: continue
        pid = parse_int(args[1])
        p2p_c2s_sites.append({'fn_idx': idx, 'fn_addr': FUNCS[idx]['addr'], 'fn': fn_label(idx),
                              'pid': pid, 'pid_raw': args[1], 'buf': args[0], 'call_pos': pos, 'inline': False})
    if "CPacketComposer::`vftable'" in body:
        # check if not already caught
        if not any(s['fn_idx'] == idx for s in p2p_c2s_sites[-3:]):
            p2p_c2s_sites.append({'fn_idx': idx, 'fn_addr': FUNCS[idx]['addr'], 'fn': fn_label(idx),
                                  'pid': None, 'pid_raw': 'inline_vftable', 'buf': None, 'call_pos': 0, 'inline': True})

out = {
    'tcp_s2c': {str(k): v for k, v in sorted(tcp_s2c.items())},
    'unresolved_tcp': unresolved_tcp,
    'tcp_c2s_sites': tcp_c2s_sites,
    'p2p_handlers': {f"{d}:{k}": v for (d, k), v in sorted(p2c_handlers.items())},
    'unresolved_p2p': unresolved_p2p,
    'p2p_c2s_sites': p2p_c2s_sites,
}
with open(_os.path.join(HERE, 'inventory.json'), 'w') as f:
    json.dump(out, f, indent=1)

print(f"TCP dispatchers scanned: {len(tcp_dispatchers)}")
print(f"TCP S->C unique packet IDs: {len(tcp_s2c)}, total handler bindings: {sum(len(v) for v in tcp_s2c.values())}")
print(f"TCP unresolved dispatcher ranges: {len(unresolved_tcp)}")
for u in unresolved_tcp:
    print("  UNRESOLVED TCP:", u[0], u[1], u[2], u[3])
print(f"TCP C->S send call sites: {len(tcp_c2s_sites)}")
c2s_const = [s for s in tcp_c2s_sites if s['pid'] is not None]
c2s_var = [s for s in tcp_c2s_sites if s['pid'] is None]
print(f"  const pid: {len(c2s_const)} ({len(set(s['pid'] for s in c2s_const))} unique IDs), variable pid: {len(c2s_var)}")
known_len = [s for s in tcp_c2s_sites if s['len'] is not None]
print(f"  known byte length: {len(known_len)} / {len(tcp_c2s_sites)}")
print(f"P2P handler unique (dir,pid): {len(p2c_handlers)} (C2H: {sum(1 for d,_ in p2c_handlers if d=='C2H')}, H2C: {sum(1 for d,_ in p2c_handlers if d=='H2C')})")
print(f"P2P unresolved ranges: {unresolved_p2p}")
print(f"P2P composer sites: {len(p2p_c2s_sites)} (const pid: {sum(1 for s in p2p_c2s_sites if s['pid'] is not None)}, inline/other: {sum(1 for s in p2p_c2s_sites if s['pid'] is None)})")
