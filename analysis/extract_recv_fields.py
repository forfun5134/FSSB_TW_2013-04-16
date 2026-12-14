#!/usr/bin/env python3
"""
Merge recv dispatch tables with recv handler field reads (type-aware).

recv_fields.json / recv_fields.txt : opcode -> [(layer, handler, fields)]

Recv handlers take the packet reader (CPacketComposer) as a parameter (usually a1
or a2), and issue sub_C6Fxxx read helpers into locals/out-params.

Read helpers:
  C6F0E0/C6F320 -> u8     (1 byte)
  C6F140        -> i16    (2 bytes; half-float in quantized send mode)
  C6F1A0/C6F200/C6F260 -> i32 (4 bytes)
  C6F2C0        -> 4-byte raw; type depends on destination declaration:
                   float* -> f32, else i32
  C6F080        -> bytes (memcpy with Size arg)
  C6F380/C6F3B0 -> NOT payload fields: copy the 16-byte out-of-band context
                   block at this+16396 (sub_C6F3B0 never advances the read
                   cursor this+16388); ignored by the extractor

Float mode: `if (dword_11B696C/11B6A68)` reads i16 half-floats, its `else` reads
plain f32 through C6F2C0. We parse ONLY the else branch when present (mapping
C6F2C0 -> f32 there).
"""
import re, json

SRC="FreeStyleU_DEVM.exe.c"
CC=r'(?:__thiscall|__cdecl|__stdcall|__fastcall|__usercall|__userpurge|__noreturn)'
fn_marker=re.compile(r'^//----- \(([0-9A-Fa-f]+)\)')
call_re=re.compile(r'\b(sub_[0-9A-Fa-f]{6})\s*\(([^;]*?)\)\s*;')
decl_re=re.compile(r'^\s*([A-Za-z_][\w:\s\*]*?)\s+(\w+)(?:\s*\[[^\]]*\])?\s*;')

lines=open(SRC,encoding='latin1').read().split('\n')
N=len(lines)
markers=[i for i,l in enumerate(lines) if fn_marker.match(l)]
spans={}
for k,mi in enumerate(markers):
    end=markers[k+1] if k+1<len(markers) else N
    spans[fn_marker.match(lines[mi]).group(1).upper()]=(mi,end)

def parse_sig(mi,end):
    buf=[]
    for j in range(mi+1,min(mi+40,end)):
        buf.append(lines[j])
        if '{' in lines[j]: break
    txt=' '.join(buf).split('{')[0]
    m=re.search(r'\b'+CC+r'\b[\w\s\*&:<>]*?\b([A-Za-z_]\w*(?:::[A-Za-z_~]\w*)*)\s*\((.*)\)',txt)
    if not m: return '??',{},[]
    params=[]; ptypes={}
    for p in m.group(2).split(','):
        p=p.strip()
        if not p or p=='void': continue
        toks=[x for x in re.split(r'[\s\*&]+',p) if x]
        if not toks: continue
        name=toks[-1]
        params.append(name)
        isptr=('*' in p)
        base=[t for t in toks[:-1]]
        isfloat=any(t=='float' for t in base)
        ptypes[name]=('f32' if (isfloat and isptr) else ('i32' if isptr else 'val'))
    return m.group(1),ptypes,params

def parse_vars(mi,end):
    """local variable types (float vs int)."""
    vt={}
    stop=end
    for j in range(mi+1,min(mi+200,end)):
        l=lines[j]
        if l.strip()=='{': break
        m=decl_re.match(l)
        if m:
            typ=m.group(1); name=m.group(2)
            isf=bool(re.search(r'\bfloat\b',typ))
            vt[name]='f32' if isf else 'i32'
    return vt

def dest_type(arg, vtypes, ptypes):
    a=arg.strip()
    a=re.sub(r'^\([^)]*\)\s*','',a)  # strip casts
    # float* param passed directly
    m=re.match(r'^(?:\(?\w+\s*\*\)?\s*)?([A-Za-z_]\w*)$',a)
    if m and m.group(1) in ptypes:
        return ptypes[m.group(1)]
    # &local
    m=re.match(r'^&\s*([A-Za-z_]\w*)$',a)
    if m and m.group(1) in vtypes:
        return vtypes[m.group(1)]
    # param with offset like a5 + 2  or (_DWORD *)a5 + 2
    m=re.search(r'\b([A-Za-z_]\w*)\s*(?:\+\s*\d+)?$',a)
    if m:
        n=m.group(1)
        if n in ptypes and ptypes[n] in ('f32','i32'):
            return ptypes[n]
        if n in vtypes:
            return vtypes[n]
    return None

def brace_block_end(start,end):
    depth=0; started=False
    for k in range(start,end):
        seg=lines[k]
        depth+=seg.count('{')-seg.count('}')
        if '{' in seg: started=True
        if started and depth<=0: return k
    return end-1

BASE={'sub_C6F0E0':'u8','sub_C6F320':'u8','sub_C6F140':'i16',
      'sub_C6F1A0':'i32','sub_C6F200':'i32','sub_C6F260':'i32','sub_C6F2C0':'i32',
      'sub_C6F080':'bytes'}

def read_type(fn, arg, vtypes, ptypes, else_mode):
    t=BASE[fn]
    if fn=='sub_C6F2C0' or fn=='sub_C6F140':
        dt=dest_type(arg,vtypes,ptypes)
        if dt=='f32': return 'f32'
        if else_mode and fn=='sub_C6F2C0' and dt is None: return 'f32'
    return t

def scan_reads(j0,j1,var,vtypes,ptypes,else_mode):
    out=[]
    for q in range(j0,j1+1):
        for m in call_re.finditer(lines[q]):
            fn=m.group(1); args=m.group(2)
            if fn not in BASE: continue
            parts=[x.strip() for x in args.split(',')]
            if not parts: continue
            if not re.search(r'\b'+re.escape(var)+r'\b',parts[0]): continue
            dest=parts[1] if len(parts)>1 else ''
            out.append(read_type(fn,dest,vtypes,ptypes,else_mode))
    return out

def collect_reads(mi,end,var,vtypes,ptypes):
    fields=[]
    j=mi+1
    while j<end and '{' not in lines[j]: j+=1
    while j<end:
        l=lines[j]
        if ('if ( dword_11B6A68' in l or 'if ( dword_11B696C' in l):
            if_end=brace_block_end(j,end)
            e=if_end+1
            while e<end and lines[e].strip()=='': e+=1
            if e<end and lines[e].strip().startswith('else'):
                eb=e
                while eb<end and '{' not in lines[eb]: eb+=1
                else_end=brace_block_end(eb,end)
                fields+=scan_reads(eb,else_end,var,vtypes,ptypes,True)
                j=else_end+1
                continue
            else:
                # no else: treat as raw (i16 stays i16)
                fields+=scan_reads(j,if_end,var,vtypes,ptypes,False)
                j=if_end+1
                continue
        for m in call_re.finditer(l):
            fn=m.group(1); args=m.group(2)
            if fn not in BASE: continue
            parts=[x.strip() for x in args.split(',')]
            if parts and re.search(r'\b'+re.escape(var)+r'\b',parts[0]):
                dest=parts[1] if len(parts)>1 else ''
                fields.append(read_type(fn,dest,vtypes,ptypes,False))
        j+=1
    return fields

byaddr={}; names={}
for addr,(mi,end) in spans.items():
    name,ptypes,params=parse_sig(mi,end)
    names[addr]=name
    vtypes=parse_vars(mi,end)
    best=None
    for v in params:
        f=collect_reads(mi,end,v,vtypes,ptypes)
        if f and (best is None or len(f)>len(best[1])):
            best=(v,f)
    if best: byaddr[addr]=best[1]

addr_by_key={}
for a in spans:
    addr_by_key['sub_'+a.lstrip('0')]=a
    addr_by_key[names[a].split('::')[-1]]=a

def lookup(handler):
    if not handler: return None
    h=handler.split('::')[-1]
    a=addr_by_key.get(h)
    return byaddr.get(a) if a else None

AUTH=['00A25300','00989D30','00979E30','00A4BE60','00A60CD0','00A28430']
disp=json.load(open('analysis/recv_dispatch_v2.json'))
out={}
for daddr,d in disp.items():
    if daddr not in AUTH: continue
    for e in d['entries']:
        out.setdefault(e['opcode'],[]).append(
            {'layer':d['label'],'handler':e['handler'],'fields':lookup(e['handler'])})

json.dump(out,open('analysis/recv_fields.json','w'),indent=0)
with open('analysis/recv_fields.txt','w') as f:
    for op in sorted(out):
        f.write(f"OPCODE {op}\n")
        seen=set()
        for r in out[op]:
            fs=','.join(r['fields']) if r['fields'] is not None else '?'
            k=(r['layer'],r['handler'],fs)
            if k in seen: continue
            seen.add(k)
            f.write(f"  [{r['layer']}] {r['handler']} fields={fs}\n")

n_known=sum(1 for op in out for r in out[op] if r['fields'] is not None)
n_tot=sum(len(out[op]) for op in out)
print("auth opcodes:",len(out),"entries:",n_tot,"with fields:",n_known,"handlers w/fields:",len(byaddr))
for a in ['00A1B370','00A245B0','00A1C150','00A25270','00A4E430','00A30320']:
    print(a, byaddr.get(a))
