#!/usr/bin/env python3
import os as _os, sys, json, re, time
HERE = _os.path.dirname(_os.path.abspath(__file__))
sys.path.insert(0, HERE)
from collections import defaultdict
from cparse import FUNCS, BODIES, ADDR2IDX, find_calls, split_args, parse_int
from switchwalk import strip_comments
from analyze_tcp import analyze_tcp_reader, analyze_tcp_senders, get_params, extract_strings_with_text, XREFS

t0 = time.time()
with open(_os.path.join(HERE, 'inventory.json')) as f:
    inv = json.load(f)

addr_callers = defaultdict(set)
for ti_s, clist in XREFS['callers'].items():
    ti = int(ti_s)
    if 0 <= ti < len(FUNCS):
        taddr = FUNCS[ti]['addr']
        for ci in clist:
            if 0 <= ci < len(FUNCS):
                addr_callers[taddr].add(FUNCS[ci]['addr'])

# ---------------- C->S ----------------
sender_fn_addrs = sorted(set(s['fn_addr'] for s in inv['tcp_c2s_sites']))
c2s_by_pid = defaultdict(list)
len_agree = 0
len_disagree = []
old_by_key = {}
for s in inv['tcp_c2s_sites']:
    old_by_key.setdefault((s['fn_addr'], s['pid'], s['len_raw']), []).append(s)

new_send_count = 0
static_new = 0
for _i, fa in enumerate(sender_fn_addrs):
    _t = time.time()
    res = analyze_tcp_senders(ADDR2IDX[fa])
    if time.time() - _t > 0.8 or _i % 100 == 0:
        print(f"  sender {_i}/{len(sender_fn_addrs)} {fa} {time.time()-_t:.2f}s", flush=True)
    # attach caller context (1-2 levels)
    cl1 = sorted(addr_callers.get(fa, []))
    cl2 = sorted({c2 for c1 in cl1[:8] for c2 in addr_callers.get(c1, [])})
    for sd in res['sends']:
        new_send_count += 1
        if isinstance(sd['len'], int): static_new += 1
        sd['callers_1'] = cl1
        sd['callers_2'] = cl2[:24]
        sd['strings'] = res['strings']
        # verify against old static len when len_raw matches
        olds = old_by_key.get((fa, sd['pid'], sd['len_raw']), [])
        for o in olds:
            if o['len'] is not None and isinstance(sd['len'], int):
                if o['len'] == sd['len']: len_agree += 1
                else: len_disagree.append((fa, sd['pid'], o['len'], sd['len'], sd['len_raw']))
        key = str(sd['pid']) if sd['pid'] is not None else f"var:{fa}"
        c2s_by_pid[key].append(sd)

# ---------------- S->C ----------------
s2c_by_pid = defaultdict(list)
reader_cache = {}
handler_bindings = defaultdict(set)

for pid_s, bindings in inv['tcp_s2c'].items():
    for b in bindings:
        h = b['handler']
        if not h or h not in ADDR2IDX:
            s2c_by_pid[pid_s].append({'owner': b['owner'], 'unresolved': b})
            continue
        idx = ADDR2IDX[h]
        clean = strip_comments(BODIES[idx])
        pnames, ptypes = get_params(clean)
        # Find which arg slot in b['stmt'] got a3 (payload)
        buf_param = None
        len_param = None
        stmt = b['stmt']
        m = re.search(r'([A-Za-z_][A-Za-z0-9_:]*)\s*\(', stmt)
        if m:
            # find matching close paren
            i = m.end(); d = 1
            while i < len(stmt) and d > 0:
                if stmt[i] == '(': d += 1
                elif stmt[i] == ')': d -= 1
                i += 1
            cargs = split_args(stmt[m.end():i-1])
            for ai, ca in enumerate(cargs):
                ca_c = re.sub(r'^\([^)]*\)\s*', '', ca.strip())
                if ca_c in ('a3', 'Src') and ai < len(pnames):
                    buf_param = pnames[ai]
                if ca_c in ('a4', '(unsigned __int16)v5') and ai < len(pnames):
                    len_param = pnames[ai]
        has_this = len(pnames) > 0 and pnames[0] == 'this'
        ckey = f"{h}:{buf_param}:{len_param}"
        # Capture inline derefs of a3 at the dispatch call site (e.g. sub_602ED0(this, *(_DWORD *)a3, 0))
        callsite_reads = []
        for dm in re.finditer(r'\*\s*\(\s*([A-Za-z_][A-Za-z0-9_ ]*?)\s*\*\s*\)\s*a3(?:\s*\+\s*(\d+))?', stmt):
            wsz = 1 if ('char' in dm.group(1) or '_BYTE' in dm.group(1)) else (2 if ('__int16' in dm.group(1) or 'short' in dm.group(1) or '_WORD' in dm.group(1)) else 4)
            callsite_reads.append({'base': '@callsite:a3', 'off': int(dm.group(2) or 0), 'width': wsz, 'kind': 'callsite_deref', 'dst': stmt[:80], 'cond': [], 'loop': [], 'fn': b['dispatcher']})
        for dm in re.finditer(r'(?<![*\w])\*a3\b', stmt):
            callsite_reads.append({'base': '@callsite:a3', 'off': 0, 'width': 4, 'kind': 'callsite_deref', 'dst': stmt[:80], 'cond': [], 'loop': [], 'fn': b['dispatcher']})
        if ckey not in reader_cache:
            _t = time.time()
            r = analyze_tcp_reader(idx, buf_param=buf_param, len_param=len_param)
            if time.time() - _t > 0.8:
                print(f"  SLOW READER {pid_s} {h} {time.time()-_t:.2f}s", flush=True)
            # length checks on len_param
            if len_param:
                checks = re.findall(r'\b' + re.escape(len_param) + r'\s*(==|!=|>=|<=|>|<)\s*(0x[0-9A-Fa-f]+u?|\d+u?|v\d+)', clean)
                r['len_checks'] = [f"{op} {val}" for op, val in dict.fromkeys(checks)]
            else:
                r['len_checks'] = []
            # if still 0 reads and single subcall with buf_param, try nested
            r['callers_1'] = sorted(addr_callers.get(h, []))
            reader_cache[ckey] = r
        r = reader_cache[ckey]
        rec = {
            'owner': b['owner'], 'dispatcher': b['dispatcher'], 'handler': h, 'sig': r['sig'],
            'buf_param': r['buf_param'], 'min_len': max(r['min_len_needed'] if isinstance(r['min_len_needed'], int) else 0, max([cr['off']+cr['width'] for cr in callsite_reads] or [0])), 'reads': callsite_reads + r['reads'],
            'len_checks': r['len_checks'], 'strings': r['strings'], 'msg_calls': r['msg_calls'],
            'via': b.get('via'), 'n_reads': len(r['reads'])
        }
        s2c_by_pid[pid_s].append(rec)

# Stats for S->C
s2c_ids = [k for k in inv['tcp_s2c'] if k.isdigit()]
s2c_with_reads = [k for k in s2c_ids if any(r.get('n_reads', 0) > 0 for r in s2c_by_pid[k])]
s2c_zero = [k for k in s2c_ids if not any(r.get('n_reads', 0) > 0 for r in s2c_by_pid[k])]

out = {
    'c2s': dict(sorted(c2s_by_pid.items(), key=lambda x: (not x[0].isdigit(), int(x[0]) if x[0].isdigit() else x[0]))),
    's2c': dict(sorted(s2c_by_pid.items(), key=lambda x: int(x[0]) if x[0].isdigit() else 0)),
}
with open(_os.path.join(HERE, 'tcp_layouts.json'), 'w') as f:
    json.dump(out, f, indent=1, ensure_ascii=False)

print(f"Elapsed: {time.time()-t0:.1f}s")
print(f"C->S send records extracted: {new_send_count} (static len: {static_new}) across {len(c2s_by_pid)} pid keys")
print(f"C->S static length agreement with inventory: {len_agree}, disagreements: {len(len_disagree)}")
bad_lens = [(k, r['fn'], r['len'], r['len_raw']) for k, rs in c2s_by_pid.items() for r in rs if isinstance(r['len'], int) and not (0 <= r['len'] <= 65535)]
print(f"C->S out-of-range static lengths: {len(bad_lens)}")
for b in bad_lens[:20]:
    print("  BAD LEN:", b)
for d in len_disagree[:20]:
    print("  LEN DISAGREE:", d)
print(f"S->C packet IDs: {len(s2c_ids)}; with >=1 extracted read: {len(s2c_with_reads)}; zero reads: {len(s2c_zero)}")
print("S->C zero-read IDs:", [int(k) for k in s2c_zero])
