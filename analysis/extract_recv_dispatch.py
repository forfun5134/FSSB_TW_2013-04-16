#!/usr/bin/env python3
"""Extract per-layer recv switch (case -> handler function) from the decompiled .c"""
import re, json
SRC="FreeStyleU_DEVM.exe.c"
lines=open(SRC,encoding='latin1').read().split('\n')
fn_marker=re.compile(r'^//----- \(([0-9A-Fa-f]+)\)')
CC=r'(?:__thiscall|__cdecl|__stdcall|__fastcall)'
sig_re=re.compile(r'\b'+CC+r'\b[\w\s\*&:<>]*?\b([A-Za-z_]\w*(?:::[A-Za-z_~]\w*)*)\s*\(')
case_re=re.compile(r'case\s+(0x[0-9A-Fa-f]+|\d+)u?\s*:')

# functions of interest (addresses) we determined
targets={'00A25300':'CLogicLayer_Game/sub_A25300 (vtable+0xFC)',
         '00989D30':'CLogicLayer_GamePractice/sub_989D30 (vtable+0xFC)',
         '00979E30':'CLogicLayer_GamePlayGround/sub_979E30 (vtable+0xFC)',
         '00A4BE60':'Game-recvd-sub_A4BE60 (72 cases)',
         '00A60CD0':'VSLobby-sub_A60CD0 (210)',
         '00A64710':'sub_A64710 (204)',
         '00A65600':'sub_A65600 (203)',
         '00A28430':'sub_A28430 (23)',
         '00A60CD0':'sub_A60CD0',
         }

markers=[i for i,l in enumerate(lines) if fn_marker.match(l)]
spans={}
for k,mi in enumerate(markers):
    a=fn_marker.match(lines[mi]).group(1)
    end=markers[k+1] if k+1<len(markers) else len(lines)
    spans[a]=(mi,end)

def find_fn_name(mi):
    for j in range(mi+1,min(mi+14,len(lines))):
        if re.search(r'\b'+CC+r'\b',lines[j]):
            m=sig_re.search(lines[j]); return m.group(1) if m else '??'
    return '??'

out={}
for addr,label in targets.items():
    if addr not in spans: print("MISSING",addr); continue
    mi,end=spans[addr]
    name=find_fn_name(mi)
    cases=[]
    for j in range(mi,end):
        m=case_re.search(lines[j])
        if not m: continue
        num=int(m.group(1),0)
        # handler = first call after case label within 8 lines
        handler=None
        for k in range(j,min(j+10,end)):
            cm=re.search(r'\b((?:sub_|[A-Za-z_]\w*::)[0-9A-Za-z_]+)\s*\(', lines[k])
            if cm and 'case' not in lines[k] and 'switch' not in lines[k]:
                handler=cm.group(1)
                break
        cases.append({'case':num,'handler':handler})
    out[addr]={'label':label,'fn':name,'cases':cases}
    print("\n===",addr,label,"fn=",name,"cases=",len(cases),"===")
    print("  ", [(c['case'],c['handler']) for c in cases[:30]], "..." if len(cases)>30 else "")

json.dump(out, open('analysis/recv_dispatch.json','w'), indent=1)
print("\nwrote analysis/recv_dispatch.json")
