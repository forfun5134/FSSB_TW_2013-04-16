#!/usr/bin/env python3
"""
Final exhaustive extractor for FreeStyleU_DEVM packets.
- send: literal composer opcodes, brace-aware merge of float-mode if/else branches
- recv: dispatch switch tables (case N -> handler fn)
- recv: handler field sequences (read helpers)
"""
import re, json, collections

SRC="FreeStyleU_DEVM.exe.c"
CC=r'(?:__thiscall|__cdecl|__stdcall|__fastcall|__usercall|__userpurge|__noreturn)'
fn_marker=re.compile(r'^//----- \(([0-9A-Fa-f]+)\)')
sig_re=re.compile(r'\b'+CC+r'\b[\w\s\*&:<>]*?\b([A-Za-z_]\w*(?:::[A-Za-z_~]\w*)*)\s*\(')
ctor0=re.compile(r'CPacketComposer::possible_ctor_or_dtor_0\(\s*(\w+)\s*,\s*(0x[0-9A-Fa-f]+|\d+)\s*\)')
getop=re.compile(r'sub_C6EFF0\(\s*(?:\(int\))?\s*(\w+)\s*\)')
case_re=re.compile(r'case\s+(0x[0-9A-Fa-f]+|\d+)\s*:')
call_re=re.compile(r'\b(sub_[0-9A-Fa-f]{6})\s*\(\s*([^;]*?)\)\s*;')

WR={'sub_C6F680':'u8','sub_C6F8C0':'u8','sub_C6F640':'u8p',
    'sub_C6F5C0':'i16','sub_C6F580':'i16p','sub_C6F600':'i16p',
    'sub_C6F780':'i32','sub_C6F800':'i32','sub_C6F740':'i32','sub_C6F6C0':'i32p','sub_C6F700':'i32p','sub_C6F7C0':'i32p',
    'sub_C6F840':'f32p','sub_C6F880':'f32','sub_C6F530':'bytes'}
RD={'sub_C6F0E0':'u8','sub_C6F320':'u8','sub_C6F140':'i16',
    'sub_C6F1A0':'i32','sub_C6F200':'i32','sub_C6F260':'i32','sub_C6F2C0':'i32',
    'sub_C6F080':'bytes'}

lines=open(SRC,encoding='latin1').read().split('\n')
N=len(lines)
markers=[i for i,l in enumerate(lines) if fn_marker.match(l)]
spans=[]
for k,mi in enumerate(markers):
    end=markers[k+1] if k+1<len(markers) else N
    spans.append((mi,end))

def fn_sig(mi):
    for j in range(mi+1,min(mi+14,N)):
        if re.search(r'\b'+CC+r'\b',lines[j]):
            m=sig_re.search(lines[j])
            return m.group(1) if m else '??'
    return '??'

fn_by_name={}
fn_by_addr={}
for (mi,end) in spans:
    nm=fn_sig(mi)
    fn_by_name.setdefault(nm,(mi,end))
    fn_by_addr[fn_marker.match(lines[mi]).group(1)]=(mi,end)

def writer_helper_fields(var, after_line, end):
    """If a composer var is passed to a helper that performs all the field writes
    (composer constructed at the call site), return the helper's write sequence."""
    calls=[]
    for k in range(after_line, min(after_line+12, end)):
        for m in re.finditer(r'\b(sub_[0-9A-Fa-f]{6})\s*\(([^;]*?)\)\s*;', lines[k]):
            args=m.group(2)
            if re.search(r'\b'+re.escape(var)+r'\b', args):
                calls.append(m.group(1))
    for fn in calls:
        sp=fn_by_name.get(fn)
        if not sp:
            continue
        mi,end2=sp
        # helper must not construct a composer itself, and must write via WR helpers
        body=lines[mi:end2]
        if any(ctor0.search(l) for l in body):
            continue
        flds=collect_writes(mi,end2,None)  # var unknown inside helper; accept any WR call
        if len(flds)>=3:
            return flds
    return []

def is_quant_if(line):
    return ('dword_11B6A68' in line or 'dword_11B696C' in line) and 'if' in line and '==' in line or \
           (('if ( dword_11B6A68' in line or 'if ( dword_11B696C' in line))

def collect_writes(mi,end,var):
    """collect Add* calls on var, merging if/else float-mode branches.
       Walks lines; when encountering a quantizer if-block, skip its body (take else branch)."""
    fields=[]
    j=mi
    # find start after composer line
    while j<end:
        l=lines[j]
        if ('if ( dword_11B6A68' in l or 'if ( dword_11B696C' in l):
            # skip to matching '}' of the if block; check for else after
            depth=0; started=False; k=j
            while k<end:
                seg=lines[k]
                depth+=seg.count('{')-seg.count('}')
                if '{' in seg: started=True
                if started and depth<=0:
                    break
                k+=1
            # skip else block too if present (we want float mode = else branch)
            j2=k+1
            # find 'else'
            while j2<end and lines[j2].strip()=='' :
                j2+=1
            if j2<end and lines[j2].strip().startswith('else'):
                # process else block normally: advance to after '{' and continue
                j=j2
                continue
            else:
                j=k+1
                continue
        for m in call_re.finditer(l):
            fn=m.group(1); args=m.group(2)
            if fn in WR and (var is None or re.search(r'\b'+re.escape(var)+r'\b',args)):
                fields.append(WR[fn])
        j+=1
    # dedupe consecutive duplicates caused by float-mode not caught (i16 followed by f32)
    out=[]
    for f in fields:
        if out and ((out[-1]=='i16' and f=='f32') or (out[-1]=='f32' and f=='i16')):
            # same logical field in two encodings -> keep f32 marker w/ alt
            out[-1]='f32|i16'
            continue
        out.append(f)
    return out

def collect_reads(mi,end,var):
    fields=[]
    for j in range(mi,end):
        for m in call_re.finditer(lines[j]):
            fn=m.group(1); args=m.group(2)
            if fn in RD and re.search(r'\b'+re.escape(var)+r'\b',args):
                fields.append(RD[fn])
    return fields

send_results=[]
recv_handlers=[]
dispatch_switches=[]
seen_send=set()

for (mi,end) in spans:
    name=fn_sig(mi); addr=fn_marker.match(lines[mi]).group(1)
    # ---- SEND ----
    for j in range(mi,end):
        for m in ctor0.finditer(lines[j]):
            var=m.group(1); op=int(m.group(2),0)
            key=(op,name)
            if key in seen_send: continue
            seen_send.add(key)
            flds=collect_writes(mi,end,var)
            if not flds:
                flds=writer_helper_fields(var, j, end)
            send_results.append({'dir':'send','opcode':op,'fn':name,'addr':addr,'fields':flds})
    # ---- RECV handler field reads ----
    recv_vars=set()
    for j in range(mi,end):
        for m in getop.finditer(lines[j]):
            recv_vars.add(m.group(1))
    for var in recv_vars:
        flds=collect_reads(mi,end,var)
        if flds:
            recv_handlers.append({'fn':name,'addr':addr,'param':var,'fields':flds})
    # ---- dispatch switch: case N: -> sub_XXX ----
    # a function with many 'case <opcode>:' and calls to sub_ handler fns
    cases=[]
    for j in range(mi,end):
        m=case_re.search(lines[j])
        if m:
            num=int(m.group(1),0)
            if (1000<=num<=70000) or (1<=num<=300):
                # find handler call in next few lines
                handler=None
                for k in range(j, min(j+5,end)):
                    cm=re.search(r'\b((?:sub_|[A-Za-z_]\w*::)[0-9A-Za-z_]+)\s*\(', lines[k])
                    if cm and 'case' not in lines[k] and 'switch' not in lines[k]:
                        handler=cm.group(1); break
                cases.append((num,handler))
    if len(cases)>=4:
        dispatch_switches.append({'fn':name,'addr':addr,'cases':cases})

payload={'send':send_results,'recv_handlers':recv_handlers,'dispatch_switches':dispatch_switches}
json.dump(payload, open('analysis/packets_final.json','w'), indent=0)

# summary
sends=send_results
ops=sorted(set(r['opcode'] for r in sends))
print("send handlers:",len(sends),"distinct opcodes:",len(ops))
print("recv handlers with field reads:",len(recv_handlers))
print("dispatch switches (>=4 cases):",len(dispatch_switches))
for d in sorted(dispatch_switches,key=lambda x:-len(x['cases']))[:10]:
    print("  ",d['fn'],d['addr'],"cases:",len(d['cases']))

# write opcode table
with open('analysis/opcode_literals.txt','w') as f:
    byop=collections.defaultdict(list)
    for r in sends: byop[r['opcode']].append(r)
    for op in sorted(byop):
        f.write(f"OPCODE {op}\n")
        seen=set()
        for r in byop[op]:
            key=(r['fn'],tuple(r['fields']))
            if key in seen: continue
            seen.add(key)
            f.write(f"  {r['fn']} [{r['addr']}] fields={','.join(r['fields'])}\n")
print("wrote analysis/opcode_literals.txt and analysis/packets_final.json")
