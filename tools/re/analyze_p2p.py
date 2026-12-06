#!/usr/bin/env python3
import os as _os, sys, json, re
HERE = _os.path.dirname(_os.path.abspath(__file__))
sys.path.insert(0, HERE)
from collections import defaultdict
from cparse import FUNCS, BODIES, ADDR2IDX, parse_locals, find_calls, split_args, parse_int, eval_len_expr, eval_stack_expr
from switchwalk import tokenize_stmts, strip_comments

READ_OPS = {
    'sub_C6F080': ('bytes', None),
    'sub_C6F0E0': ('u8', 1),
    'sub_C6F320': ('u8', 1),
    'sub_C6F140': ('u16', 2),
    'sub_C6F1A0': ('u32', 4),
    'sub_C6F200': ('u32', 4),
    'sub_C6F260': ('i32', 4),
    'sub_C6F2C0': ('f32', 4),
}
WRITE_OPS = {
    'sub_C6F530': ('bytes', None),
    'sub_C6F580': ('u16_ptr', 2),
    'sub_C6F5C0': ('u16', 2),
    'sub_C6F600': ('u16', 2),
    'sub_C6F640': ('u8_ptr', 1),
    'sub_C6F680': ('u8', 1),
    'sub_C6F8C0': ('u8', 1),
    'sub_C6F6C0': ('u32_ptr', 4),
    'sub_C6F700': ('u32_ptr', 4),
    'sub_C6F740': ('u32', 4),
    'sub_C6F780': ('u32', 4),
    'sub_C6F7C0': ('u32_ptr', 4),
    'sub_C6F800': ('u32', 4),
    'sub_C6F840': ('f32_ptr', 4),
    'sub_C6F880': ('f32', 4),
}

STR_RE = re.compile(r'"((?:[^"\\]|\\.)*)"')

def norm_var(expr):
    e = expr.strip()
    while True:
        e2 = re.sub(r'^\((?:int|char\s*\*|_BYTE\s*\*|unsigned\s+__int16\s*\*|_DWORD\s*\*|void\s*\*)\)\s*', '', e).strip()
        if e2.startswith('(') and e2.endswith(')'):
            d = 0; ok = True
            for i, ch in enumerate(e2):
                if ch == '(': d += 1
                elif ch == ')':
                    d -= 1
                    if d == 0 and i < len(e2)-1: ok = False; break
            if ok: e2 = e2[1:-1].strip()
        if e2 == e: break
        e = e2
    return e

def fmt_off(o):
    if isinstance(o, int): return str(o)
    return str(o)

def add_off(o, n):
    if isinstance(o, int) and isinstance(n, int): return o + n
    return f"{o}+{n}"

def analyze_p2p_fn(idx, pkt_param_hint=None, mode=None, depth=0, seen=None):
    """Walk function body, extract ordered read/write ops on a composer/decomposer.
    Returns dict with ops, pkt_var, aliases, strings, helpers."""
    if seen is None: seen = set()
    body = BODIES[idx]
    locs = parse_locals(body)
    clean = strip_comments(body)
    sig = clean[:clean.find('{')]
    items = tokenize_stmts(clean[clean.find('{')+1:clean.rfind('}')])

    body_calls = set(m.group(1) for m in re.finditer(r'\b(sub_C6F[0-9A-F]{3})\s*\(', clean))
    has_r = bool(body_calls & set(READ_OPS))
    has_w = bool(body_calls & set(WRITE_OPS))
    if mode == 'read':
        ops_table = READ_OPS
    elif mode == 'write':
        ops_table = WRITE_OPS
    else:
        ops_table = READ_OPS if has_r else WRITE_OPS

    pkt_vars = set()
    obj_pid = {}
    if pkt_param_hint:
        pkt_vars.add(pkt_param_hint)
    for pos, cname, args, _ in find_calls(body, tuple(ops_table.keys())):
        if args:
            pkt_vars.add(norm_var(args[0]))
    if mode == 'write':
        for m in re.finditer(r'possible_ctor_or_dtor_0\s*\(\s*([^,]+),\s*([^)]+)\)', clean):
            v = norm_var(m.group(1))
            pkt_vars.add(v)
            pidv = parse_int(m.group(2).strip())
            if pidv is not None:
                obj_pid[v] = pidv
    if mode == 'read':
        for m in re.finditer(r'sub_C6EF10\s*\(\s*([^,]+),', clean):
            pkt_vars.add(norm_var(m.group(1)))

    # Simple local value map for f16 compression detection & constant loop bounds
    assigns = {}
    for m in re.finditer(r'\b(v\d+|a\d+)\s*=\s*([^;]+);', clean):
        assigns.setdefault(m.group(1), []).append(m.group(2).strip())

    # Parameter names from signature
    params = re.findall(r'([A-Za-z_]\w*)\s*(?:,|$|\))', sig[sig.find('(')+1:])
    # more robust: split top-level commas of param list
    pstr = sig[sig.find('(')+1:sig.rfind(')')]
    pnames = []
    for p in split_args(pstr):
        p = re.sub(r'@<[^>]+>', '', p).strip()
        if not p or p == 'void': continue
        m = re.search(r'([A-Za-z_]\w*)\s*(?:\[\d*\])?$', p)
        if m: pnames.append(m.group(1))

    out_ops = []
    strings = list(dict.fromkeys(STR_RE.findall(clean)))
    subcalls = []

    def val_note(expr):
        e = expr.strip()
        # check if local assigned from sub_A424B0 / sub_9A7F70
        m = re.match(r'^(?:&\s*)?(v\d+)(?:\[0\])?$', e)
        if m:
            vn = m.group(1)
            for rhs in assigns.get(vn, []):
                if 'sub_9A7F70' in rhs:
                    inner = rhs[rhs.find('(')+1:rhs.rfind(')')]
                    return f"f16({inner})"
            # check if passed to sub_A424B0
            if re.search(r'\bsub_A424B0\s*\(\s*' + vn + r'\b', clean):
                dests = re.findall(r'([^=;]+)=\s*sub_A424B0\s*\(\s*' + vn + r'\s*\)', clean)
                return f"f16({vn})" + (f" -> {dests[0].strip()}" if dests else "")
        return e

    def emit_op(st, off, conds, loop_ctx):
        added = []
        new_off = off
        for m in re.finditer(r'\b(sub_C6F[0-9A-F]{3})\s*\(', st):
            cname = m.group(1)
            if cname not in ops_table: continue
            i = m.end(); d = 1
            while i < len(st) and d > 0:
                if st[i] == '(': d += 1
                elif st[i] == ')': d -= 1
                i += 1
            args = split_args(st[m.end():i-1])
            if not args or norm_var(args[0]) not in pkt_vars:
                continue
            if (cname in READ_OPS and ops_table is WRITE_OPS) or (cname in WRITE_OPS and ops_table is READ_OPS):
                continue
            typ, width = ops_table[cname]
            val = args[1] if len(args) > 1 else ''
            if width is None:
                sz_expr = args[2] if len(args) > 2 else '?'
                w = eval_len_expr(sz_expr, locs)
                if w is None:
                    w = parse_int(sz_expr)
                if w is None and sz_expr in assigns:
                    rhs_vals = [parse_int(rhs) for rhs in assigns[sz_expr]]
                    rhs_vals = [x for x in rhs_vals if x is not None]
                    if len(set(rhs_vals)) == 1:
                        w = rhs_vals[0]
                if w is None or w == 0:
                    w = f"dyn({sz_expr})"
                width_use = w
            else:
                width_use = width
            note = val_note(val)
            if mode == 'read':
                mm = re.match(r'^&\s*(v\d+)(?:\[0\])?$', val.strip())
                if mm and mm.group(1) in locs:
                    lt = locs[mm.group(1)]['type']
                    if width == 1 and lt == 'char': note += ' [i8]'
                    elif width == 2 and lt in ('__int16', 'short'): note += ' [i16]'
                    elif width == 4 and lt == 'int': note += ' [i32]'
            op = {
                'off': new_off, 'width': width_use, 'type': typ, 'val': note,
                'raw_val': val, 'obj': norm_var(args[0]), 'pid': obj_pid.get(norm_var(args[0])),
                'cond': [c for c in conds if 'sub_C6EEF0' not in c and 'possible_ctor' not in c],
                'loop': list(loop_ctx), 'fn': FUNCS[idx]['addr']
            }
            added.append(op)
            if isinstance(width_use, int):
                new_off = add_off(new_off, width_use)
            else:
                new_off = f"{new_off}+{width_use}"
        return new_off, added

    # Path-sensitive walk: state = (off, conds, loop_ctx, ops_list)
    def walk(nodes, states):
        for nd in nodes:
            kind = nd[0]
            next_states = []
            if kind == 'stmt':
                st = nd[1]
                m_alias = re.match(r'^(v\d+)\s*=\s*(\(int\)\s*)?([A-Za-z_]\w*)\s*$', st.strip())
                if m_alias and m_alias.group(3) in pkt_vars:
                    pkt_vars.add(m_alias.group(1))
                for m in re.finditer(r'\b(sub_[0-9A-Fa-f]{6,8})\s*\(', st):
                    nm = m.group(1)
                    if nm not in ops_table and nm not in READ_OPS and nm not in WRITE_OPS:
                        subcalls.append(nm.upper())
                helper_callees = []
                if depth < 3:
                    for m in re.finditer(r'\b(sub_[0-9A-Fa-f]{6,8})\s*\(', st):
                        nm = m.group(1)
                        if nm in ops_table or nm in READ_OPS or nm in WRITE_OPS or nm in ('sub_A57890', 'sub_A57A80', 'sub_A1A8D0', 'sub_AEEFE0', 'sub_AEEE60', 'sub_AEEF20', 'sub_B0BD80', 'sub_C6F4C0', 'sub_C6F480'): continue
                        i = m.end(); d = 1
                        while i < len(st) and d > 0:
                            if st[i] == '(': d += 1
                            elif st[i] == ')': d -= 1
                            i += 1
                        hargs = split_args(st[m.end():i-1])
                        matched_slot = None
                        for ai, ha_expr in enumerate(hargs):
                            if norm_var(ha_expr) in pkt_vars:
                                matched_slot = ai
                                break
                        if matched_slot is not None:
                            ha = nm[4:].upper().zfill(8)
                            if ha in ADDR2IDX and ha not in seen:
                                helper_callees.append((ha, matched_slot))
                for (off, conds, loop_ctx, ops_l) in states:
                    noff, added = emit_op(st, off, conds, loop_ctx)
                    cur_off, cur_ops = noff, (ops_l + added if added else ops_l)
                    for ha, slot in helper_callees:
                        callee_clean = strip_comments(BODIES[ADDR2IDX[ha]])
                        csig = callee_clean[:callee_clean.find('{')]
                        cpstr = csig[csig.find('(')+1:csig.rfind(')')]
                        cparams = []
                        for p in split_args(cpstr):
                            p = re.sub(r'@<[^>]+>', '', p).strip()
                            if not p or p == 'void': continue
                            mm = re.search(r'([A-Za-z_]\w*)\s*(?:\[\d*\])?$', p)
                            if mm: cparams.append(mm.group(1))
                        hint = cparams[slot] if slot < len(cparams) else None
                        sub = analyze_p2p_fn(ADDR2IDX[ha], pkt_param_hint=hint, mode=mode, depth=depth+1, seen=seen | {FUNCS[idx]['addr']})
                        # rebase sub paths onto cur_off
                        if sub['paths']:
                            best = sub['paths'][0]
                            rebased = []
                            for op in best['ops']:
                                if hint is not None and op['obj'] != hint:
                                    continue
                                op2 = dict(op)
                                if isinstance(cur_off, int) and isinstance(op['off'], int):
                                    op2['off'] = cur_off + op['off']
                                rebased.append(op2)
                            cur_ops = cur_ops + rebased
                            if rebased and isinstance(cur_off, int) and isinstance(rebased[-1]['off'], int) and isinstance(rebased[-1]['width'], int) and not rebased[-1]['loop']:
                                cur_off = rebased[-1]['off'] + rebased[-1]['width']
                            elif rebased:
                                cur_off = f"{cur_off}+{best['end_off']}"
                    next_states.append((cur_off, conds, loop_ctx, cur_ops))
            elif kind == 'if':
                cond = nd[1].strip()
                t_states = walk(nd[2], [(o, c + [cond], l, ops) for (o, c, l, ops) in states])
                if nd[3]:
                    f_states = walk(nd[3], [(o, c + [f"!({cond})"], l, ops) for (o, c, l, ops) in states])
                    next_states = t_states + f_states
                else:
                    next_states = t_states + states
            elif kind == 'switch':
                next_states = []
                has_def = any(cv is None for cv, _ in nd[2])
                for cv, cnodes in nd[2]:
                    lbl = f"{nd[1]}=={cv}" if cv is not None else 'default'
                    next_states.extend(walk(cnodes, [(o, c + [f"switch({nd[1]}):{lbl}"], l, ops) for (o, c, l, ops) in states]))
                if not has_def:
                    next_states.extend(states)
            elif kind == 'loop':
                hdr = nd[2]
                trip = None
                m = re.search(r';\s*([A-Za-z_]\w*)\s*<\s*([^;]+);', hdr)
                if m:
                    trip = m.group(2).strip()
                elif nd[1] == 'for':
                    # for (;;) with break
                    trip = 'until_break'
                else:
                    trip = f"while({hdr})"
                for (off, conds, loop_ctx, ops_l) in states:
                    # zero-trip path (for/while) + one-or-more-trip path
                    body_states = walk(nd[3], [(off, conds, loop_ctx + [f"loop<{trip}>"], [])])
                    if nd[1] in ('for', 'while') and 'until_break' not in str(trip):
                        next_states.append((off, conds, loop_ctx, ops_l))
                    for (boff, bconds, bloop, bops) in body_states:
                        ti = parse_int(str(trip)) if trip is not None else None
                        if ti is not None and ti >= 1 and isinstance(off, int) and isinstance(boff, int):
                            rep_ops = []
                            cur = off
                            per = boff - off
                            for k in range(ti):
                                for op in bops:
                                    op2 = dict(op)
                                    if isinstance(op['off'], int):
                                        op2['off'] = cur + (op['off'] - off)
                                    rep_ops.append(op2)
                                cur += per
                            next_states.append((cur, conds, loop_ctx, ops_l + rep_ops))
                        else:
                            next_states.append((f"{off}+N({trip})*({boff}-{off})" if not isinstance(boff, int) else f"{off}+N({trip})*{boff-off}", conds, loop_ctx, ops_l + bops))
            else:
                next_states = states
            # dedupe/merge states by (off, layout of ops)
            seen_sig = {}
            merged = []
            for stt in next_states:
                key = (str(stt[0]), layout_sig(stt[3]))
                if key not in seen_sig:
                    seen_sig[key] = True
                    merged.append(stt)
            states = merged[:64]
        return states

    final_states = walk(items, [(0, [], [], [])])
    # Choose the canonical op list: default build flags (dword_11B6xxx == 0) if available, else longest/first
    def state_score(stt):
        ops_l = stt[3]
        penalty = 0
        for op in ops_l:
            for c in op['cond']:
                if re.search(r'dword_11B6[0-9A-Fa-f]+ != 0', c) and not c.startswith('!('):
                    penalty += 1
        return (penalty, -len(ops_l))
    final_states.sort(key=state_score)
    out_ops = final_states[0][3] if final_states else []
    all_paths = [{'end_off': stt[0], 'layout': layout_sig(stt[3]), 'ops': stt[3]} for stt in final_states]
    return {
        'addr': FUNCS[idx]['addr'],
        'sig': FUNCS[idx]['sig'].split('\n')[0],
        'mode': ('both' if has_r and has_w and mode is None else (mode or ('read' if has_r else 'write'))),
        'pkt_vars': sorted(pkt_vars),
        'obj_pid': obj_pid,
        'params': pnames,
        'ops': out_ops,
        'paths': all_paths,
        'strings': strings,
        'subcalls': sorted(set(subcalls)),
    }

def layout_sig(ops, ignore_f16=False):
    """Canonical size sequence for cross-checking sender vs receiver."""
    res = []
    for op in ops:
        t = op['type'].replace('_ptr', '')
        if t == 'u32' or t == 'i32': t = 'w32'
        if t == 'f16' or 'f16(' in op['val']:
            if ignore_f16:
                t = 'f32'
            else:
                t = 'u16'
        w = op['width']
        real_conds = [c for c in op['cond'] if 'sub_C6EEF0' not in c and not c.startswith('!(') or (not c.startswith('!(sub_C6EEF0') and 'sub_C6EEF0' not in c)]
        real_conds = [c for c in op['cond'] if 'sub_C6EEF0' not in c and 'possible_ctor' not in c]
        cond = '?' if real_conds else ''
        loop = f"*{op['loop'][-1]}" if op['loop'] else ''
        res.append(f"{cond}{t}[{w}]{loop}")
    return ' '.join(res)


def norm_lsig(lsig):
    toks = []
    for t in lsig.split():
        t = t.lstrip('?')
        t = re.sub(r'\*loop<[^>]*>', '*loop', t)
        t = re.sub(r'bytes\[dyn\([^)]*\)\]', 'bytes[dyn]', t)
        toks.append(t)
    return ' '.join(toks)

def total_static_len(ops):
    # compute per-path length when no dynamic sizes
    base = 0
    has_cond = False
    for op in ops:
        if op['cond']: has_cond = True
        if not isinstance(op['width'], int): return None
        if op['loop']:
            m = re.search(r'loop<(\d+)>', op['loop'][-1])
            if not m: return None
            base += op['width'] * int(m.group(1))
        else:
            base += op['width']
    return ('cond', base) if has_cond else base

if __name__ == '__main__':
    with open(_os.path.join(HERE, 'inventory.json')) as f:
        inv = json.load(f)

    analyzed = {}
    def get_analysis(addr, mode=None):
        if addr not in ADDR2IDX: return None
        key = f"{addr}:{mode}"
        if key not in analyzed:
            if mode is None:
                r = analyze_p2p_fn(ADDR2IDX[addr], mode='read')
                w = analyze_p2p_fn(ADDR2IDX[addr], mode='write')
                r['write_ops'] = w['ops']
                r['write_layout'] = layout_sig(w['ops'])
                r['write_paths'] = w['paths']
                analyzed[key] = r
            else:
                analyzed[key] = analyze_p2p_fn(ADDR2IDX[addr], mode=mode)
        return analyzed[key]

    p2p_report = {}
    # Handlers
    for dk, bindings in inv['p2p_handlers'].items():
        d, pid_s = dk.split(':')
        pid = int(pid_s)
        ent = p2p_report.setdefault(str(pid), {'pid': pid, 'c2h': [], 'h2c': [], 'senders': []})
        seen_h = set()
        for b in bindings:
            h = b['handler']
            if (d, h) in seen_h: continue
            seen_h.add((d, h))
            a = get_analysis(h)
            if not a: continue
            rec = {'owner': b['owner'], 'handler': h, 'sig': a['sig'],
                   'layout': layout_sig(a['ops']), 'static_len': total_static_len(a['ops']),
                   'ops': a['ops'], 'paths': a['paths'], 'write_layout': a['write_layout'], 'write_paths': a['write_paths'], 'write_ops': a['write_ops'], 'strings': a['strings'], 'subcalls': a['subcalls'], 'via': b.get('via')}
            # follow nested helper if ops empty and single subcall taking decomposer
            if not a['ops']:
                body = BODIES[ADDR2IDX[h]]
                for sc in a['subcalls']:
                    sa = sc[4:].upper().zfill(8)
                    if sa in ADDR2IDX:
                        sub_a = get_analysis(sa)
                        if sub_a and sub_a['ops']:
                            rec['nested'] = {'handler': sa, 'layout': layout_sig(sub_a['ops']), 'ops': sub_a['ops']}
                            break
            ent['c2h' if d == 'C2H' else 'h2c'].append(rec)

    # Senders
    for s in inv['p2p_c2s_sites']:
        pid = s['pid']
        if pid is None: continue
        a = get_analysis(s['fn_addr'])
        if not a: continue
        # Only keep composer writes for the specific buffer of this site
        buf_v = norm_var(s['buf']) if s['buf'] else None
        ops = [op for op in a['write_ops'] if buf_v is None or op['obj'] == buf_v]
        ent = p2p_report.setdefault(str(pid), {'pid': pid, 'c2h': [], 'h2c': [], 'senders': []})
        ent['senders'].append({
            'fn': s['fn_addr'], 'sig': a['sig'], 'buf': buf_v,
            'write_layout': layout_sig(ops), 'write_paths': [p for p in a['write_paths'] if any(op['obj'] == buf_v for op in p['ops'])] or a['write_paths'], 'static_len': total_static_len(ops),
            'ops': ops, 'strings': a['strings'], 'subcalls': a['subcalls']
        })

    # Cross-check C2H handler layouts vs sender layouts
    matches = {'exact': 0, 'mismatch': 0, 'no_counterpart': 0}
    mismatch_list = []
    for pid_s, ent in sorted(p2p_report.items(), key=lambda x: int(x[0])):
        c2h_layouts = set(norm_lsig(p['layout']) for r in ent['c2h'] for p in r.get('paths', []) if p['layout'])
        h2c_layouts = set(norm_lsig(p['layout']) for r in ent['h2c'] for p in r.get('paths', []) if p['layout'])
        s_layouts = set(norm_lsig(p['layout']) for s in ent['senders'] for p in s.get('write_paths', []) if p['layout'])
        relay_layouts = set(norm_lsig(p['layout']) for r in ent['c2h'] for p in r.get('write_paths', []) if p['layout'] and any(op.get('pid') in (None, int(pid_s)) for op in p['ops']) and not any(op.get('pid') not in (None, int(pid_s)) for op in p['ops']))
        if c2h_layouts and s_layouts:
            if c2h_layouts & s_layouts: matches['exact'] += 1
            else:
                matches['mismatch'] += 1
                mismatch_list.append((int(pid_s), 'C2H vs send', sorted(c2h_layouts), sorted(s_layouts)))
        elif h2c_layouts and s_layouts:
            if h2c_layouts & s_layouts: matches['exact'] += 1
            else:
                matches['mismatch'] += 1
                mismatch_list.append((int(pid_s), 'H2C vs send', sorted(h2c_layouts), sorted(s_layouts)))
        else:
            matches['no_counterpart'] += 1
        if relay_layouts and h2c_layouts:
            if relay_layouts & h2c_layouts:
                matches['relay_verified'] = matches.get('relay_verified', 0) + 1
            else:
                matches['relay_mismatch'] = matches.get('relay_mismatch', 0) + 1
                mismatch_list.append((int(pid_s), 'HostRelay vs H2C', sorted(relay_layouts), sorted(h2c_layouts)))

    with open(_os.path.join(HERE, 'p2p_layouts.json'), 'w') as f:
        json.dump(p2p_report, f, indent=1)

    print("P2P unique IDs:", len(p2p_report))
    print("Cross-check summary:", matches)
    for mm in mismatch_list:
        print("  MISMATCH", mm)
    with_ops = sum(1 for e in p2p_report.values() if any(r['ops'] or r.get('nested') for r in e['c2h'] + e['h2c']))
    print("P2P IDs with extracted handler ops:", with_ops)
