#!/usr/bin/env python3
"""
Exhaustive, literal-only extractor for FreeStyleU_DEVM packet definitions.
Outputs:
  analysis/packets.json  - every literal opcode, direction, function, field sequence
"""
import re, json, collections

SRC = "FreeStyleU_DEVM.exe.c"
CC = r'(?:__thiscall|__cdecl|__stdcall|__fastcall|__usercall|__userpurge|__noreturn)'
fn_marker = re.compile(r'^//----- \(([0-9A-Fa-f]+)\)')
sig_re = re.compile(r'\b' + CC + r'\b[\w\s\*&:<>]*?\b([A-Za-z_]\w*(?:::[A-Za-z_~]\w*)*)\s*\(')

# literal-only opcode compose: CPacketComposer::possible_ctor_or_dtor_0(var, LITERAL)
ctor0 = re.compile(r'CPacketComposer::possible_ctor_or_dtor_0\(\s*(\w+)\s*,\s*(0x[0-9A-Fa-f]+|\d+)\s*\)')
# decomposer-init (recv) variants
dec0 = re.compile(r'CPacketDecomposer::possible_ctor_or_dtor_(?:0|1)\(\s*(\w+)')
# decomposer opcode fetch: sub_C6EFF0(var)
getop = re.compile(r'sub_C6EFF0\(\s*(?:\(int\))?\s*(\w+)\s*\)')

# writer helpers  name -> (type, human)
WR = {
 'sub_C6F680':'u8','sub_C6F8C0':'u8','sub_C6F640':'u8*',
 'sub_C6F5C0':'i16','sub_C6F580':'i16*','sub_C6F600':'i16',
 'sub_C6F780':'i32','sub_C6F800':'i32','sub_C6F6C0':'i32*','sub_C6F700':'i32','sub_C6F7C0':'i32',
 'sub_C6F840':'f32*','sub_C6F880':'f32',
 'sub_C6F530':'bytes','sub_C6F4C0':'finalize',
}
# reader helpers
RD = {
 'sub_C6F0E0':'u8','sub_C6F320':'u8',
 'sub_C6F140':'i16',
 'sub_C6F1A0':'i32','sub_C6F200':'i32','sub_C6F260':'i32','sub_C6F2C0':'i32',
 'sub_C6F080':'bytes','sub_C6F050':'len','sub_C6F530':'bytes',
}
call_re = re.compile(r'\b(sub_C6[0-9A-Fa-f]{4})\s*\(\s*([^;]*?)\)\s*;')

lines = open(SRC, encoding='latin1').read().split('\n')
n = len(lines)

# Identify function spans by //----- markers
markers = [i for i,l in enumerate(lines) if fn_marker.match(l)]
spans = []
for k,mi in enumerate(markers):
    end = markers[k+1] if k+1 < len(markers) else n
    spans.append((mi, end))
print("functions:", len(spans))

def fn_sig(mi):
    # signature = first line containing CC within first ~12 lines after marker
    for j in range(mi+1, min(mi+14, n)):
        l = lines[j]
        if re.search(r'\b'+CC+r'\b', l):
            m = sig_re.search(l)
            return (m.group(1) if m else '??'), j
    return '??', mi

results = []   # list of dicts
seen = set()

for (mi, end) in spans:
    name, sigline = fn_sig(mi)
    addr = fn_marker.match(lines[mi]).group(1)
    # gather body text
    body_lines = lines[mi:end]

    # --- SEND: composer with literal opcode ---
    # map var -> opcode, in line order
    comp_ops = {}   # var -> (op, lineno_idx)
    for j in range(mi, end):
        for m in ctor0.finditer(lines[j]):
            var = m.group(1); op = int(m.group(2),0)
            comp_ops[var] = (op, j)
    # For each composer var, collect the writer calls on that var in order
    for var,(op,opline) in comp_ops.items():
        fields = []
        for j in range(opline, end):
            for m in call_re.finditer(lines[j]):
                fn = m.group(1); args = m.group(2)
                if fn in WR:
                    if re.search(r'\b'+re.escape(var)+r'\b', args):
                        if fn == 'sub_C6F4C0': continue
                        fields.append(WR[fn])
        key = ('S', op, name)
        if key in seen: continue
        seen.add(key)
        results.append({'dir':'send','opcode':op,'fn':name,'addr':addr,'fields':fields})

    # --- RECV: get opcode via sub_C6EFF0(var) where var is decomposer param ---
    # Heuristic: handlers whose signature is (this, a2) and call sub_C6EFF0(a2)
    # Collect reader calls on a2 (or the decomposer param that is passed to sub_C6EFF0)
    recv_vars = set()
    for j in range(mi, end):
        for m in getop.finditer(lines[j]):
            recv_vars.add(m.group(1))
    # determine decomposer param names: those used in reader calls
    for var in recv_vars:
        # collect all reader calls on `var`
        fields = []
        for j in range(mi, end):
            for m in call_re.finditer(lines[j]):
                fn = m.group(1); args = m.group(2)
                if fn in RD and re.search(r'\b'+re.escape(var)+r'\b', args):
                    if fn == 'sub_C6F050': continue
                    fields.append(RD[fn])
        if fields:
            key = ('R', name, no := var)
            # opcode is not literal here (it's runtime), record as dispatch-handler
            results.append({'dir':'recv','fn':name,'addr':addr,'fields':fields,'param':var})

# Deduplicate and save
with open('analysis/packets.json','w') as f:
    json.dump(results, f, indent=0)

# summary
sends = [r for r in results if r['dir']=='send']
recvs = [r for r in results if r['dir']=='recv']
ops = sorted(set(r['opcode'] for r in sends))
print("send handlers (literal opcodes):", len(sends), "distinct opcodes:", len(ops))
print("recv reader funcs:", len(recvs))
print("opcodes:", ops)
with open('analysis/opcode_literals.txt','w') as f:
    byop = collections.defaultdict(list)
    for r in sends: byop[r['opcode']].append(r)
    for op in sorted(byop):
        f.write(f"OPCODE {op}\n")
        for r in byop[op]:
            f.write(f"  {r['fn']}  [{r['addr']}]  fields={','.join(r['fields'])}\n")
print("wrote analysis/opcode_literals.txt")
