#!/usr/bin/env python3
"""
Build the master recv-dispatch table with resolved relative offsets.
For each layer dispatcher, find:
  - direct 'case N' / 'if (v == N)' patterns
  - relative 'v -= BASE; switch (v)' patterns
  - vtable calls (*(...*v + OFF)) and direct function calls
Then, for direct calls, extract the recv handler's field-read sequence.
"""
import re, json, collections
SRC="FreeStyleU_DEVM.exe.c"
raw=open(SRC,encoding='latin1').read()
lines=raw.split('\n')
fn_marker=re.compile(r'^//----- \(([0-9A-Fa-f]+)\)')
CC=r'(?:__thiscall|__cdecl|__stdcall|__fastcall)'
sig_re=re.compile(r'\b'+CC+r'\b[\w\s\*&:<>]*?\b([A-Za-z_]\w*(?:::[A-Za-z_~]\w*)*)\s*\(')

markers=[i for i,l in enumerate(lines) if fn_marker.match(l)]
spans={}
order=[]
for k,mi in enumerate(markers):
    a=fn_marker.match(lines[mi]).group(1)
    end=markers[k+1] if k+1<len(markers) else len(lines)
    spans[a]=(mi,end); order.append(a)

def fn_name(addr):
    mi=spans[addr][0]
    for j in range(mi+1,min(mi+14,len(lines))):
        if re.search(r'\b'+CC+r'\b',lines[j]):
            m=sig_re.search(lines[j]); return m.group(1) if m else '??'
    return '??'

# known dispatchers (by function address in hex marker)
dispatchers={
 '00A25300':'CLogicLayer_Game',
 '00989D30':'CLogicLayer_GamePractice',
 '00979E30':'CLogicLayer_GamePlayGround',
 '00A4BE60':'RecvGame_sub_A4BE60 (CLogicLayer_Game-lobby/logic)',
 '00A60CD0':'CLogicLayer_VSLobby',
 '00A64710':'Dispatch_sub_A64710',
 '00A65600':'Dispatch_sub_A65600',
 '00A28430':'Dispatch_sub_A28430',
}
# vtable base symbols seen
VT={0xA1A520:'CLogicLayer_Game',0xA0C6D0:'CLogicLayer_Game',0xA19E00:'CLogicLayer_Game'}
# For each dispatcher, parse from function start to end
result={}
for addr,label in dispatchers.items():
    if addr not in spans: continue
    mi,end=spans[addr]
    # find relative offsets
    relbase=0
    entries=[]
    # Walk lines, track 'vXX -= BASE' then its following switch
    cur_switch_base=None
    pending_base=None
    i=mi
    # We'll do a simpler scan: find all 'case N:' and all 'if ( ..., == N )' / 'vNN == N'
    for j in range(mi,end):
        l=lines[j]
        mrel=re.search(r'\b(v\d+)\s*-=\s*(0x[0-9A-Fa-f]+|\d+)', l)
        if mrel:
            pending_base=(mrel.group(1), int(mrel.group(2),0))
        if 'switch' in l and '(' in l:
            # determine base for this switch if it's on the same var
            ms=re.search(r'switch\s*\(\s*(\w+)\s*\)', l)
            if ms and pending_base and ms.group(1)==pending_base[0]:
                cur_switch_base=pending_base[1]
            else:
                cur_switch_base=0
        mcase=re.match(r'\s*case\s+(0x[0-9A-Fa-f]+|\d+)u?\s*:', l)
        if mcase:
            num=int(mcase.group(1),0)
            opcode = num + (cur_switch_base or 0)
            # find next call/indirect call within 10 lines
            handler=None; kind=None
            for k in range(j,min(j+12,end)):
                lk=lines[k]
                # direct call
                mc=re.search(r'\b(sub_[0-9A-Fa-f]{6})\s*\(', lk)
                # virtual call '(*(... )(*v33 + OFF))(v33, ...)'
                mv=re.search(r'\*\(__thiscall[^)]*\*\s*\)\s*\(\s*\*[^+]+\+\s*(\d+)\s*\)\s*\(', lk)
                if mv:
                    handler='vtable+'+mv.group(1); kind='vcall'; break
                if mc and 'switch' not in lk:
                    handler=mc.group(1); kind='call'; break
            entries.append({'opcode':opcode,'case':num,'base':cur_switch_base or 0,'handler':handler,'kind':kind})
        # direct equality
        meq=re.search(r'==\s*(0x[0-9A-Fa-f]+|\d+)\b', l)
        if meq and ('if ' in l or 'else if' in l) and j>mi+3:
            val=int(meq.group(1),0)
            if 1000<=val<=40000:
                # check if followed by call within 4 lines
                handler=None;kind=None
                for k in range(j,min(j+5,end)):
                    mc=re.search(r'\b(sub_[0-9A-Fa-f]{6})\s*\(', lines[k])
                    if mc: handler=mc.group(1); kind='call'; break
                entries.append({'opcode':val,'case':val,'base':0,'handler':handler,'kind':kind})
    result[addr]={'label':label,'fn':fn_name(addr),'entries':entries}

# Dedup entries per dispatcher
for addr,d in result.items():
    seen=set(); uniq=[]
    for e in d['entries']:
        key=(e['opcode'],e['handler'])
        if key in seen: continue
        seen.add(key); uniq.append(e)
    d['entries']=uniq

json.dump(result, open('analysis/recv_dispatch_full.json','w'), indent=1)
for addr,d in result.items():
    print("\n=== %s %s fn=%s entries=%d ==="%(addr,d['label'],d['fn'],len(d['entries'])))
    ops=sorted(set(e['opcode'] for e in d['entries']))
    print("  opcodes:",ops[:40], "..." if len(ops)>40 else "")
