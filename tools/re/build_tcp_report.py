#!/usr/bin/env python3
import os as _os, sys, json, re, time
HERE = _os.path.dirname(_os.path.abspath(__file__))
sys.path.insert(0, HERE)
from collections import defaultdict
from cparse import FUNCS, BODIES, ADDR2IDX, split_args
from switchwalk import strip_comments
from analyze_tcp import analyze_tcp_reader, analyze_tcp_senders, combine_read_bounds, get_params, XREFS
from c2s_length_audit import compare_c2s_length_records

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
        key = str(sd['pid']) if sd['pid'] is not None else f"var:{fa}"
        c2s_by_pid[key].append(sd)

c2s_length_audit = compare_c2s_length_records(
    inv['tcp_c2s_sites'],
    [record for records in c2s_by_pid.values() for record in records],
)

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
            'buf_param': r['buf_param'], 'min_len': combine_read_bounds(r['min_len_needed'], callsite_reads), 'reads': callsite_reads + r['reads'],
            'len_checks': r['len_checks'], 'strings': r['strings'], 'msg_calls': r['msg_calls'],
            'via': b.get('via'), 'n_reads': len(r['reads'])
        }
        s2c_by_pid[pid_s].append(rec)

# Independently analyze the CInterfaceLayer base dispatcher. These routes are
# not copied into the per-layer inventory: a concrete layer is covered only if
# its code actually calls this base implementation.
s2c_base_by_pid = defaultdict(list)
for pid_s, actions in inv.get('tcp_s2c_base', {}).items():
    for action in actions:
        analyzed_calls = []
        for call in action.get('calls', []):
            handler = call.get('handler')
            call_record = {'handler': handler, 'via': call.get('via')}
            if handler == '005EB9C0':
                call_record.update({
                    'indirect': True,
                    'sig': FUNCS[ADDR2IDX[handler]]['sig'].split('\n')[0],
                    'min_len': None,
                    'reads': [],
                    'n_reads': 0,
                    'strings': [],
                    'note': 'forwards to current UI window vtable slot 43 (+172); payload reader is dynamic',
                })
            elif handler and handler in ADDR2IDX:
                reader = analyze_tcp_reader(ADDR2IDX[handler])
                call_record.update({
                    'indirect': False,
                    'sig': reader['sig'],
                    'buf_param': reader['buf_param'],
                    'min_len': reader['min_len_needed'],
                    'reads': reader['reads'],
                    'n_reads': len(reader['reads']),
                    'strings': reader['strings'],
                })
            else:
                base_slot_handler = call.get('base_vtable_handler')
                note = 'unresolved call target'
                if base_slot_handler:
                    note = (
                        f"runtime `{call.get('via')}` dispatch; dynamic object target not resolved; "
                        f"CInterfaceLayer default slot implementation is {base_slot_handler}"
                    )
                call_record.update({
                    'indirect': True,
                    'base_vtable_handler': base_slot_handler,
                    'sig': None,
                    'min_len': None,
                    'reads': [],
                    'n_reads': 0,
                    'strings': [],
                    'note': note,
                })
            analyzed_calls.append(call_record)
        s2c_base_by_pid[pid_s].append({
            'owner': action.get('owner', 'CInterfaceLayer_base'),
            'dispatcher': action.get('dispatcher', '005EB290'),
            'scope': action.get('scope', 'base-only; not a per-layer binding'),
            'stmt': action.get('stmt', ''),
            'calls': analyzed_calls,
        })

# Stats for S->C
s2c_ids = [k for k in inv['tcp_s2c'] if k.isdigit()]
s2c_with_reads = [k for k in s2c_ids if any(r.get('n_reads', 0) > 0 for r in s2c_by_pid[k])]
s2c_zero = [k for k in s2c_ids if not any(r.get('n_reads', 0) > 0 for r in s2c_by_pid[k])]

out = {
    'c2s': dict(sorted(c2s_by_pid.items(), key=lambda x: (not x[0].isdigit(), int(x[0]) if x[0].isdigit() else x[0]))),
    's2c': dict(sorted(s2c_by_pid.items(), key=lambda x: int(x[0]) if x[0].isdigit() else 0)),
    's2c_base': dict(sorted(s2c_base_by_pid.items(), key=lambda x: int(x[0]))),
    's2c_base_meta': inv.get('tcp_s2c_base_meta', {}),
    's2c_base_callers': inv.get('tcp_s2c_base_callers', []),
    's2c_base_slot43_scope': inv.get('tcp_s2c_base_slot43_scope', {}),
    's2c_base_call_graph': inv.get('tcp_s2c_base_call_graph', {}),
    's2c_base_forwarder_meta': inv.get('tcp_s2c_base_forwarder_meta', {}),
}
with open(_os.path.join(HERE, 'tcp_layouts.json'), 'w') as f:
    json.dump(out, f, indent=1, ensure_ascii=False)

print(f"Elapsed: {time.time()-t0:.1f}s")
print(f"C->S send records extracted: {new_send_count} (static len: {static_new}) across {len(c2s_by_pid)} pid keys")
print(
    "C->S one-to-one length cross-check: "
    f"{len(c2s_length_audit['agreements'])}/{c2s_length_audit['inventory_static_count']} "
    "inventory-known static records agree; "
    f"{len(c2s_length_audit['newly_static'])} additional records resolved by loop-aware analysis; "
    f"{len(c2s_length_audit['disagreements'])} disagreements; "
    f"{len(c2s_length_audit['lost_static'])} previously static records unresolved"
)
bad_lens = [(k, r['fn'], r['len'], r['len_raw']) for k, rs in c2s_by_pid.items() for r in rs if isinstance(r['len'], int) and not (0 <= r['len'] <= 65535)]
print(f"C->S out-of-range static lengths: {len(bad_lens)}")
for b in bad_lens[:20]:
    print("  BAD LEN:", b)
for d in c2s_length_audit['disagreements'][:20]:
    print("  LEN DISAGREE:", d)
print(f"S->C packet IDs: {len(s2c_ids)}; with >=1 extracted read: {len(s2c_with_reads)}; zero reads: {len(s2c_zero)}")
base_meta = out['s2c_base_meta']
print(
    "S->C base routine: "
    f"{len(s2c_base_by_pid)} PIDs / {sum(len(actions) for actions in s2c_base_by_pid.values())} actions; "
    f"overlap {base_meta.get('layer_overlap_pid_count')}, "
    f"base-only {base_meta.get('base_only_pid_count')}, "
    f"union {base_meta.get('union_pid_count')} (scope remains independent)"
)
base_slot43_scope = out['s2c_base_slot43_scope']
print(
    "S->C primary RTTI slot[43] scope: "
    f"{base_slot43_scope.get('primary_derived_class_count', 0)} classes; "
    f"{base_slot43_scope.get('confirmed_direct_caller_class_count', 0)} direct-xref confirmed, "
    f"{base_slot43_scope.get('not_confirmed_by_direct_xref_class_count', 0)} without direct-xref evidence "
    "(indirect/runtime paths unresolved)"
)
slot43_target_analysis = base_slot43_scope.get('target_analysis', {})
print(
    "S->C slot[43] target-body audit: "
    f"{slot43_target_analysis.get('unique_target_function_count', 0)} unique targets / "
    f"{slot43_target_analysis.get('decompiled_target_body_count', 0)} decompiled bodies; "
    f"{slot43_target_analysis.get('shared_target_function_count', 0)} target addresses shared across RTTI vtables "
    f"({slot43_target_analysis.get('shared_target_extra_class_entry_count', 0)} extra class entries); "
    f"entry classifications {slot43_target_analysis.get('target_entry_body_classification_counts', {})}; "
    f"{slot43_target_analysis.get('runtime_vtable_dispatch_route_count', 0)} runtime vtable routes; "
    f"{slot43_target_analysis.get('runtime_vtable_receiver_binding_verified_count', 0)} this-bound; "
    f"{slot43_target_analysis.get('runtime_vtable_primary_rtti_candidate_count', 0)} owner-primary RTTI candidates/"
    f"{slot43_target_analysis.get('runtime_vtable_primary_rtti_unique_candidate_count', 0)} unique "
    f"({slot43_target_analysis.get('runtime_vtable_primary_rtti_candidate_body_count', 0)} bodies); "
    f"factory cases {slot43_target_analysis.get('runtime_vtable_owner_factory_case_route_count', 0)}/"
    f"{slot43_target_analysis.get('runtime_vtable_dispatch_route_count', 0)} routes across "
    f"{slot43_target_analysis.get('runtime_vtable_owner_factory_case_owner_count', 0)} owners; "
    f"unique primary RTTI route-pair tables "
    f"{slot43_target_analysis.get('runtime_vtable_primary_rtti_route_pair_unique_count', 0)}/"
    f"{slot43_target_analysis.get('runtime_vtable_dispatch_route_count', 0)}; "
    "runtime class/override unproven"
)
base_call_graph = out['s2c_base_call_graph']
print(
    "S->C direct-call xref closure: "
    f"{base_call_graph.get('reachable_slot43_entry_count', 0)} / "
    f"{base_call_graph.get('slot43_entry_count', 0)} slot[43] entries reach base; "
    f"{base_call_graph.get('transitive_only_entry_count', 0)} transitive-only "
    "(vtable/function-pointer edges excluded)"
)
print("S->C zero-read IDs:", [int(k) for k in s2c_zero])
