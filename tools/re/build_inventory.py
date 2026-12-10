#!/usr/bin/env python3
import sys, json, re
from collections import defaultdict, deque
import os as _os
HERE = _os.path.dirname(_os.path.abspath(__file__))

sys.path.insert(0, HERE)
from cparse import FUNCS, BODIES, ADDR2IDX, parse_locals, find_calls, eval_len_expr, eval_stack_expr, parse_int
from switchwalk import extract_dispatcher


def vtable_receiver_binding(stmt, slot):
    """Prove whether a decompiled vtable call reads this->vptr and passes this."""
    normalized = re.sub(r'\s+', ' ', stmt or '')
    receiver_arg_is_this = bool(re.search(r'\)\s*\(\s*this\s*,', normalized))
    indexed_vptr = re.search(
        r'\(\s*\*\s*(?:\(\s*_DWORD\s*\*\s*\)\s*)?this\s*\)\s*\[\s*(\d+)\s*\]',
        normalized,
    )
    offset_vptr = re.search(
        r'\(\s*\*\s*(?:\(\s*_DWORD\s*\*\s*\)\s*)?this\s*\+\s*(\d+)\s*\)',
        normalized,
    )
    vptr_matches_slot = bool(
        indexed_vptr and int(indexed_vptr.group(1)) == slot
        or offset_vptr and int(offset_vptr.group(1)) == slot * 4
    )
    return {
        'primary_rtti_candidate_receiver_argument': 'this' if receiver_arg_is_this else None,
        'primary_rtti_candidate_vptr_base': 'this' if vptr_matches_slot else None,
        'primary_rtti_candidate_receiver_binding_status': (
            'vptr lookup and explicit receiver argument both use this'
            if receiver_arg_is_this and vptr_matches_slot else 'not established from call expression'
        ),
    }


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

# Include the family name prefix plus classes whose PyClassInformer signature
# explicitly records CInterfaceLayer as a base (for example CInterfacePopupSelect).
layer_family_owners = {
    cname for cname in cls_vt if cname.startswith('CInterfaceLayer_')
}
for fn in FUNCS:
    match = re.search(
        r'virtual method of ([A-Za-z_][A-Za-z0-9_]*) \(\1: CInterfaceLayer(?:,|\))',
        fn['sig'],
    )
    if match and match.group(1) != 'CInterfaceLayer' and match.group(1) in cls_vt:
        layer_family_owners.add(match.group(1))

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

# The CInterfaceLayer base implementation is a separately callable fallback,
# not a dispatcher that every concrete layer necessarily invokes. Keep its
# action records in a separate inventory namespace rather than manufacturing
# owner-layer bindings for each derived layer.
base_dispatcher = '005EB290'
base_idx = ADDR2IDX[base_dispatcher]
base_res, base_pre = extract_dispatcher(BODIES[base_idx])
base_vt = cls_vt.get('CInterfaceLayer')
tcp_s2c_base = defaultdict(list)
for pid, actions in base_res.items():
    if not isinstance(pid, int):
        continue
    for action in actions:
        targets = []
        for call in action['calls']:
            if call.startswith('SUB_'):
                handler = call[4:].upper().zfill(8)
                targets.append({'handler': handler if handler in ADDR2IDX else None, 'via': call})
            elif call.startswith('vtable['):
                slot = int(call[7:-1])
                # The call uses the runtime object's vtable, which may override
                # this slot. Keep the CInterfaceLayer entry as a fallback note,
                # never as the unique resolved handler for every derived layer.
                target = int(base_vt['entries'][slot], 16) if base_vt and slot < len(base_vt['entries']) else None
                targets.append({
                    'handler': None,
                    'via': call,
                    'base_vtable_handler': f"{target:08X}" if target else None,
                })
            else:
                targets.append({'handler': None, 'via': call})
        tcp_s2c_base[pid].append({
            'owner': 'CInterfaceLayer_base',
            'dispatcher': base_dispatcher,
            'scope': 'base-only; not a per-layer binding',
            'calls': targets,
            'stmt': action['stmt'],
        })
# Record direct base-dispatch call paths without copying base routes into each
# derived layer's binding set. A caller is accepted only when RTTI's slot 43
# points to that function and its decompiled body directly calls the base.
slot43_owners = defaultdict(list)
for cname, vt in cls_vt.items():
    if cname in layer_family_owners and len(vt['entries']) > 43:
        addr = f"{int(vt['entries'][43], 16):08X}"
        slot43_owners[addr].append(cname)
for owners in slot43_owners.values():
    owners.sort()

base_direct_xref_indices = sorted(set(XREFS['callers'].get(str(base_idx), [])))
base_callers = []
unmapped_base_direct_xrefs = []
for caller_idx in base_direct_xref_indices:
    caller_addr = FUNCS[caller_idx]['addr']
    owners = slot43_owners.get(caller_addr, [])
    body = BODIES[caller_idx]
    call_match = re.search(r'\bsub_5EB290\s*\(', body)
    if not call_match or not owners:
        reasons = []
        if not call_match:
            reasons.append('xref caller has no matching direct call expression in decompiled body')
        if not owners:
            reasons.append('caller is not a primary RTTI slot[43] target in the CInterfaceLayer family scope')
        unmapped_base_direct_xrefs.append({
            'dispatcher': caller_addr,
            'reason': '; '.join(reasons),
        })
        continue
    first_control = re.search(r'\b(?:if|switch|for|while)\s*\(', body)
    before_control = first_control is None or call_match.start() < first_control.start()
    caller_res, _ = extract_dispatcher(body)
    local_pid_count = sum(isinstance(pid, int) for pid in caller_res)
    for owner in owners:
        base_callers.append({
            'owner': owner,
            'dispatcher': caller_addr,
            'vtable_slot': 43,
            'base_call_before_first_control_flow': before_control,
            'local_dispatch_pid_count': local_pid_count,
        })
base_callers.sort(key=lambda item: (item['owner'], item['dispatcher']))
# Walk only statically enumerated direct-call xrefs backwards from the base.
# This can expose helper-mediated paths but deliberately cannot traverse vtable
# or other function-pointer edges.
base_call_graph_depth = {base_idx: 0}
base_call_graph_queue = deque([base_idx])
while base_call_graph_queue:
    callee_idx = base_call_graph_queue.popleft()
    for caller_idx in XREFS['callers'].get(str(callee_idx), []):
        if caller_idx not in base_call_graph_depth:
            base_call_graph_depth[caller_idx] = base_call_graph_depth[callee_idx] + 1
            base_call_graph_queue.append(caller_idx)
confirmed_base_call_addrs = {caller['dispatcher'] for caller in base_callers}
base_slot43_entries = []
slot43_runtime_vtable_dispatches = []
primary_rtti_vtables = []
for primary_vtable in VTABLES:
    if primary_vtable.get('offset') != 0:
        continue
    primary_match = re.match(r'\.\?AV(.+?)@@', primary_vtable.get('rtti', ''))
    if primary_match:
        primary_rtti_vtables.append((primary_match.group(1), primary_vtable))

# CGameFactoryImp::sub_59B7B0 is the virtual factory method whose switch cases
# directly call CInterfaceLayer constructors. Record selector cases only as
# construction metadata; this does not identify the runtime object at a call site.
interface_factory_addr = '0059B7B0'
interface_factory_vtable = cls_vt.get('CGameFactoryImp')
interface_factory_slots = [
    slot for slot, target in enumerate(interface_factory_vtable.get('entries', []))
    if int(target, 16) == int(interface_factory_addr, 16)
] if interface_factory_vtable else []
interface_factory_vtable_slot = interface_factory_slots[0] if len(interface_factory_slots) == 1 else None
interface_factory_body = BODIES[ADDR2IDX[interface_factory_addr]]
interface_factory_case_selectors = defaultdict(list)
for case_match in re.finditer(
    r'(?m)^[ \t]*case[ \t]+(\d+)[ \t]*:(.*?)(?=^[ \t]*(?:case[ \t]+\d+|default)[ \t]*:)',
    interface_factory_body,
    re.S,
):
    selector = int(case_match.group(1))
    for constructor_owner in set(re.findall(
        r'(CInterfaceLayer_[A-Za-z0-9_]+)::possible_ctor_or_dtor(?:_\d+)?',
        case_match.group(2),
    )):
        interface_factory_case_selectors[constructor_owner].append(selector)

for owner in sorted(layer_family_owners):
    vt = cls_vt.get(owner)
    if not vt or len(vt['entries']) <= 43:
        continue
    dispatcher = f"{int(vt['entries'][43], 16):08X}"
    target_idx = ADDR2IDX.get(dispatcher)
    target_body = BODIES[target_idx] if target_idx is not None else ''
    target_signature = FUNCS[target_idx]['sig'] if target_idx is not None else ''
    direct_base_call = bool(re.search(r'\bsub_5EB290\s*\(', target_body))
    local_dispatch, _ = extract_dispatcher(target_body) if target_body else ({}, [])
    local_pid_count = sum(isinstance(pid, int) for pid in local_dispatch)
    body_without_comments = re.sub(r'//[^\n]*', '', target_body)
    body_start = body_without_comments.find('{')
    body_end = body_without_comments.rfind('}')
    body_content = (
        body_without_comments[body_start + 1:body_end].strip()
        if body_start >= 0 and body_end > body_start else ''
    )
    if target_idx is None:
        body_classification = 'target_body_unavailable'
    elif direct_base_call:
        body_classification = 'direct_base_call'
    elif body_content == ';':
        body_classification = 'empty_body'
    elif local_pid_count:
        body_classification = 'local_pid_dispatch_without_direct_base_call'
    elif re.fullmatch(r'return\s+a1\s*;', body_content):
        body_classification = 'returns_first_argument'
    else:
        body_classification = 'other_body_without_direct_base_call'
    runtime_vtable_dispatches = []
    for pid, actions in local_dispatch.items():
        if not isinstance(pid, int):
            continue
        for action in actions:
            for call in action['calls']:
                if call.startswith('vtable['):
                    slot = int(call[7:-1])
                    candidate_target = (
                        int(vt['entries'][slot], 16) if slot < len(vt['entries']) else None
                    )
                    candidate_addr = f"{candidate_target:08X}" if candidate_target is not None else None
                    candidate_idx = ADDR2IDX.get(candidate_addr) if candidate_addr else None
                    candidate_signature = FUNCS[candidate_idx]['sig'] if candidate_idx is not None else ''
                    candidate_method_owners = list(dict.fromkeys(re.findall(
                        r'virtual method of ([A-Za-z_][A-Za-z0-9_]*)\s*\(', candidate_signature
                    )))
                    owner_factory_selectors = sorted(set(interface_factory_case_selectors.get(owner, [])))
                    owner_factory_selector = (
                        owner_factory_selectors[0] if len(owner_factory_selectors) == 1 else None
                    )
                    owner_primary_dispatcher = int(vt['entries'][43], 16)
                    primary_rtti_dispatcher_match_owners = []
                    primary_rtti_slot_target_match_owners = []
                    primary_rtti_route_pair_match_owners = []
                    for primary_owner, primary_vtable in primary_rtti_vtables:
                        entries = primary_vtable.get('entries', [])
                        if len(entries) > 43 and int(entries[43], 16) == owner_primary_dispatcher:
                            primary_rtti_dispatcher_match_owners.append(primary_owner)
                        if candidate_target is not None and len(entries) > slot \
                                and int(entries[slot], 16) == candidate_target:
                            primary_rtti_slot_target_match_owners.append(primary_owner)
                        if candidate_target is not None and len(entries) > max(43, slot) \
                                and int(entries[43], 16) == owner_primary_dispatcher \
                                and int(entries[slot], 16) == candidate_target:
                            primary_rtti_route_pair_match_owners.append(primary_owner)
                    primary_rtti_dispatcher_match_owners.sort()
                    primary_rtti_slot_target_match_owners.sort()
                    primary_rtti_route_pair_match_owners.sort()
                    receiver_binding = vtable_receiver_binding(action.get('stmt', ''), slot)
                    route = {
                        'pid': pid,
                        'slot': slot,
                        'byte_offset': slot * 4,
                        'owner_factory_method': interface_factory_addr,
                        'owner_factory_vtable_slot': interface_factory_vtable_slot,
                        'owner_factory_case_selector': owner_factory_selector,
                        'owner_factory_case_selector_count': len(owner_factory_selectors),
                        'primary_rtti_dispatcher_match_owners': primary_rtti_dispatcher_match_owners,
                        'primary_rtti_slot_target_match_owners': primary_rtti_slot_target_match_owners,
                        'primary_rtti_route_pair_match_owners': primary_rtti_route_pair_match_owners,
                        'primary_rtti_route_pair_match_count': len(primary_rtti_route_pair_match_owners),
                        **receiver_binding,
                        'primary_rtti_vtable_target': candidate_addr,
                        'primary_rtti_vtable_target_body_status': (
                            'decompiled' if candidate_idx is not None else 'not_found'
                        ),
                        'primary_rtti_vtable_target_pyclassinformer_method_owners': candidate_method_owners,
                        'primary_rtti_vtable_target_direct_call_graph_min_edges_to_base': (
                            base_call_graph_depth.get(candidate_idx) if candidate_idx is not None else None
                        ),
                        'target_resolution': (
                            'owner_primary_rtti_candidate_known; runtime class/override not proven'
                            if candidate_target else 'owner_primary_rtti_candidate_unavailable'
                        ),
                    }
                    if route not in runtime_vtable_dispatches:
                        runtime_vtable_dispatches.append(route)
                        slot43_runtime_vtable_dispatches.append({
                            'owner': owner,
                            'dispatcher': dispatcher,
                            **route,
                        })
    runtime_vtable_dispatches.sort(key=lambda item: (item['pid'], item['slot']))
    method_owners = list(dict.fromkeys(re.findall(
        r'virtual method of ([A-Za-z_][A-Za-z0-9_]*)\s*\(', target_signature
    )))
    target_vtable_owners = slot43_owners.get(dispatcher, [])
    base_slot43_entries.append({
        'owner': owner,
        'dispatcher': dispatcher,
        'base_direct_xref_evidence': (
            'confirmed' if dispatcher in confirmed_base_call_addrs else 'not_found'
        ),
        'base_call_graph_min_direct_xref_edges': (
            base_call_graph_depth.get(target_idx) if target_idx is not None else None
        ),
        'slot43_target_body_status': 'decompiled' if target_idx is not None else 'not_found',
        'slot43_body_classification': body_classification,
        'slot43_target_vtable_owners': target_vtable_owners,
        'slot43_target_pyclassinformer_method_owners': method_owners,
        'slot43_local_dispatch_pid_count': local_pid_count,
        'slot43_runtime_vtable_dispatches': runtime_vtable_dispatches,
    })
slot43_runtime_vtable_dispatches.sort(
    key=lambda item: (item['owner'], item['pid'], item['slot'], item['dispatcher'])
)
slot43_body_classification_counts = defaultdict(int)
slot43_unique_body_classification_counts = defaultdict(int)
slot43_unique_body_statuses = {}
slot43_unique_body_classifications = {}
for entry in base_slot43_entries:
    slot43_body_classification_counts[entry['slot43_body_classification']] += 1
    slot43_unique_body_statuses.setdefault(
        entry['dispatcher'], entry['slot43_target_body_status']
    )
    slot43_unique_body_classifications.setdefault(
        entry['dispatcher'], entry['slot43_body_classification']
    )
for classification in slot43_unique_body_classifications.values():
    slot43_unique_body_classification_counts[classification] += 1
slot43_shared_target_vtable_owner_groups = [
    {'dispatcher': dispatcher, 'vtable_owners': owners}
    for dispatcher, owners in sorted(slot43_owners.items())
    if len(owners) > 1
]
slot43_target_analysis = {
    'target_entry_count': len(base_slot43_entries),
    'unique_target_function_count': len(slot43_unique_body_statuses),
    'shared_target_function_count': len(slot43_shared_target_vtable_owner_groups),
    'shared_target_extra_class_entry_count': sum(
        len(group['vtable_owners']) - 1 for group in slot43_shared_target_vtable_owner_groups
    ),
    'shared_target_vtable_owner_groups': slot43_shared_target_vtable_owner_groups,
    'decompiled_target_body_count': sum(
        status == 'decompiled' for status in slot43_unique_body_statuses.values()
    ),
    'unavailable_target_body_count': sum(
        status != 'decompiled' for status in slot43_unique_body_statuses.values()
    ),
    'target_entry_body_classification_counts': dict(sorted(slot43_body_classification_counts.items())),
    'unique_target_body_classification_counts': dict(sorted(slot43_unique_body_classification_counts.items())),
    'runtime_vtable_dispatch_function_count': len({
        item['dispatcher'] for item in slot43_runtime_vtable_dispatches
    }),
    'runtime_vtable_dispatch_route_count': len(slot43_runtime_vtable_dispatches),
    'runtime_vtable_slots': sorted({item['slot'] for item in slot43_runtime_vtable_dispatches}),
    'runtime_vtable_primary_rtti_candidate_count': sum(
        item['primary_rtti_vtable_target'] is not None for item in slot43_runtime_vtable_dispatches
    ),
    'runtime_vtable_primary_rtti_candidate_body_count': sum(
        item['primary_rtti_vtable_target_body_status'] == 'decompiled'
        for item in slot43_runtime_vtable_dispatches
    ),
    'runtime_vtable_primary_rtti_unique_candidate_count': len({
        item['primary_rtti_vtable_target'] for item in slot43_runtime_vtable_dispatches
        if item['primary_rtti_vtable_target'] is not None
    }),
    'runtime_vtable_receiver_binding_verified_count': sum(
        item['primary_rtti_candidate_receiver_binding_status']
        == 'vptr lookup and explicit receiver argument both use this'
        for item in slot43_runtime_vtable_dispatches
    ),
    'runtime_vtable_owner_factory_method': interface_factory_addr,
    'runtime_vtable_owner_factory_vtable_slot': interface_factory_vtable_slot,
    'runtime_vtable_owner_factory_case_route_count': sum(
        item['owner_factory_case_selector'] is not None
        for item in slot43_runtime_vtable_dispatches
    ),
    'runtime_vtable_owner_factory_case_owner_count': len({
        item['owner'] for item in slot43_runtime_vtable_dispatches
        if item['owner_factory_case_selector'] is not None
    }),
    'runtime_vtable_owner_factory_cases': [
        {
            'owner': owner,
            'selector': selectors[0],
        }
        for owner in sorted({item['owner'] for item in slot43_runtime_vtable_dispatches})
        for selectors in [sorted(set(interface_factory_case_selectors.get(owner, [])))]
        if len(selectors) == 1
    ],
    'runtime_vtable_primary_rtti_dispatcher_unique_count': sum(
        item['primary_rtti_dispatcher_match_owners'] == [item['owner']]
        for item in slot43_runtime_vtable_dispatches
    ),
    'runtime_vtable_primary_rtti_slot_target_unique_count': sum(
        item['primary_rtti_slot_target_match_owners'] == [item['owner']]
        for item in slot43_runtime_vtable_dispatches
    ),
    'runtime_vtable_primary_rtti_route_pair_unique_count': sum(
        item['primary_rtti_route_pair_match_owners'] == [item['owner']]
        and item['primary_rtti_route_pair_match_count'] == 1
        for item in slot43_runtime_vtable_dispatches
    ),
    'runtime_vtable_candidate_direct_call_graph_reaches_base_count': sum(
        item['primary_rtti_vtable_target_direct_call_graph_min_edges_to_base'] is not None
        for item in slot43_runtime_vtable_dispatches
    ),
    'runtime_vtable_target_resolution': 'owner primary RTTI candidates recorded; runtime class/override and downstream indirect calls remain unresolved',
    'runtime_vtable_dispatches': slot43_runtime_vtable_dispatches,
}
base_slot43_scope = {
    'rtti_vtable_offset': 0,
    'owner_prefix': 'CInterfaceLayer_',
    'pyclassinformer_direct_base_additions': sorted(
        entry['owner'] for entry in base_slot43_entries
        if not entry['owner'].startswith('CInterfaceLayer_')
    ),
    'vtable_slot': 43,
    'primary_derived_class_count': len(base_slot43_entries),
    'raw_direct_xref_function_count': len(base_direct_xref_indices),
    'confirmed_direct_caller_class_count': sum(
        entry['base_direct_xref_evidence'] == 'confirmed' for entry in base_slot43_entries
    ),
    'not_confirmed_by_direct_xref_class_count': sum(
        entry['base_direct_xref_evidence'] == 'not_found' for entry in base_slot43_entries
    ),
    'unmapped_direct_xref_callers': unmapped_base_direct_xrefs,
    'target_analysis': slot43_target_analysis,
    'entries': base_slot43_entries,
}
base_slot43_call_graph_depths = [
    entry['base_call_graph_min_direct_xref_edges']
    for entry in base_slot43_entries
    if entry['base_call_graph_min_direct_xref_edges'] is not None
]
base_slot43_call_graph = {
    'edge_scope': 'transitive closure of xrefs.json direct-call edges only',
    'target_dispatcher': base_dispatcher,
    'slot43_entry_count': len(base_slot43_entries),
    'reachable_slot43_entry_count': len(base_slot43_call_graph_depths),
    'immediate_direct_caller_entry_count': sum(depth == 1 for depth in base_slot43_call_graph_depths),
    'transitive_only_entry_count': sum(depth > 1 for depth in base_slot43_call_graph_depths),
    'max_shortest_path_edges': max(base_slot43_call_graph_depths, default=0),
    'indirect_or_vtable_edges_included': False,
}
base_fallback_dispatcher = '008A9360'
base_fallback_res, _ = extract_dispatcher(BODIES[ADDR2IDX[base_fallback_dispatcher]])
base_fallback_pid_cases = sorted(pid for pid in base_fallback_res if isinstance(pid, int))
base_fallback_vtable_dispatches = sorted(
    [
        {
            'pid': pid,
            'slot': int(call[7:-1]),
            'byte_offset': int(call[7:-1]) * 4,
        }
        for pid, actions in base_fallback_res.items() if isinstance(pid, int)
        for action in actions for call in action['calls'] if call.startswith('vtable[')
    ],
    key=lambda item: (item['pid'], item['slot']),
)
base_forwarder_meta = {
    'dispatcher': '005EB9C0',
    'dispatch_gate': {
        'function': '005F7F20',
        'object_field_offset_bytes': 148,
        'required_value': 'nonzero',
    },
    'dynamic_vtable_dispatch': {
        'slot': 43,
        'byte_offset': 172,
        'condition': 'dispatch gate nonzero, or PID 8370 after special setup',
        'special_case_pid': 8370,
    },
    'fallback': {
        'handler': base_fallback_dispatcher,
        'condition': 'dispatch gate zero and PID is not 8370',
        'global_gate': {
            'function': '00603770',
            'object_field_offset_bytes': 4,
            'required_value': 'nonzero',
        },
        'pid_cases': base_fallback_pid_cases,
        'runtime_vtable_dispatches': base_fallback_vtable_dispatches,
    },
    'runtime_target_resolved': False,
}

base_ids = set(tcp_s2c_base)
layer_ids = {int(pid) for pid in tcp_s2c if str(pid).isdigit()}
base_forwarder_ids = {
    pid for pid, actions in tcp_s2c_base.items()
    if any(any(call['handler'] == '005EB9C0' for call in action['calls']) for action in actions)
}
base_tcp_meta = {
    'dispatcher': base_dispatcher,
    'scope': 'CInterfaceLayer base routine only; not called by every layer by assumption',
    'pid_count': len(base_ids),
    'action_count': sum(len(actions) for actions in tcp_s2c_base.values()),
    'forwarder_pid_count': len(base_forwarder_ids),
    'named_or_virtual_pid_count': len(base_ids - base_forwarder_ids),
    'layer_overlap_pid_count': len(base_ids & layer_ids),
    'base_only_pid_count': len(base_ids - layer_ids),
    'union_pid_count': len(base_ids | layer_ids),
    'base_only_pids': sorted(base_ids - layer_ids),
}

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
    'tcp_s2c_base': {str(k): v for k, v in sorted(tcp_s2c_base.items())},
    'tcp_s2c_base_meta': base_tcp_meta,
    'tcp_s2c_base_callers': base_callers,
    'tcp_s2c_base_slot43_scope': base_slot43_scope,
    'tcp_s2c_base_call_graph': base_slot43_call_graph,
    'tcp_s2c_base_forwarder_meta': base_forwarder_meta,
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
print(
    f"TCP base routine {base_dispatcher}: {base_tcp_meta['pid_count']} PIDs / "
    f"{base_tcp_meta['action_count']} actions; {base_tcp_meta['forwarder_pid_count']} generic forwards / "
    f"{base_tcp_meta['named_or_virtual_pid_count']} named-or-virtual routes; "
    f"overlap {base_tcp_meta['layer_overlap_pid_count']}, base-only {base_tcp_meta['base_only_pid_count']}, "
    f"union {base_tcp_meta['union_pid_count']} PIDs (not per-layer bindings)"
)
print(
    f"TCP derived slot[43] implementations directly calling the base routine: {len(base_callers)}; "
    f"at-entry-before-branch calls: {sum(1 for caller in base_callers if caller['base_call_before_first_control_flow'])}; "
    f"with no local case PID: {sum(1 for caller in base_callers if caller['local_dispatch_pid_count'] == 0)}"
)
print(
    f"RTTI primary derived slot[43] scope: {base_slot43_scope['primary_derived_class_count']} classes; "
    f"{base_slot43_scope['confirmed_direct_caller_class_count']} direct-xref confirmed, "
    f"{base_slot43_scope['not_confirmed_by_direct_xref_class_count']} without direct-xref evidence "
    "(indirect/runtime paths unresolved)"
)
print(
    f"Direct-call xref closure reaches base from {base_slot43_call_graph['reachable_slot43_entry_count']} "
    f"/ {base_slot43_call_graph['slot43_entry_count']} slot[43] entries; "
    f"{base_slot43_call_graph['transitive_only_entry_count']} transitive-only paths "
    "(vtable/function-pointer edges excluded)"
)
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
