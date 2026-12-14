#!/usr/bin/env python3
"""
Recv-dispatch extractor v2 (corrected).

Fixes vs v1:
  * per-case bodies end at the next case/default at the same brace depth, at an
    explicit break/return at depth 0, or when the enclosing switch closes —
    no bleeding into following cases
  * relative switch bases are scoped to their own switch (`var -= N`)
  * switch variable parsed through casts: `switch ((__int16)v8)` -> v8
  * virtual-call handlers resolved through the class vtable in the PE:
    `(*(...)(*this + OFF))(this, a3)` -> slot OFF/4 -> vtable -> func VA -> name
    (covers both `*v33 + 368` and `*(_DWORD *)this + 372` / `*v + OFF` forms)
  * non-opcode switches dropped (sub_A64710 / sub_A65600 are VL mini-game
    sub-type switches, not packet dispatchers)

Output: analysis/recv_dispatch_v2.json
"""
import re, json, struct

DUMP="FreeStyleU_DEVM.exe.c"
EXE="FreeStyleU_DEVM.exe"

# ---------------- PE ----------------
pe=open(EXE,'rb').read()
pe_off=struct.unpack_from('<I',pe,0x3c)[0]
nsec=struct.unpack_from('<H',pe,pe_off+6)[0]
optsz=struct.unpack_from('<H',pe,pe_off+20)[0]
imagebase=struct.unpack_from('<I',pe,pe_off+24+28)[0]
secs=[]
_o=pe_off+24+optsz
for _i in range(nsec):
    _s=_o+40*_i
    _nm=pe[_s:_s+8].rstrip(b'\0').decode('latin1')
    _vs,_va,_rs,_ro=struct.unpack_from('<4I',pe,_s+8)
    secs.append((_nm,_va,_vs,_ro,_rs))

def va_to_off(va):
    rva=va-imagebase
    for nm,sva,svs,ro,rs in secs:
        if sva<=rva<sva+max(svs,rs):
            return ro+(rva-sva)
    return None

def read_u32(va):
    o=va_to_off(va)
    return None if o is None else struct.unpack_from('<I',pe,o)[0]

def vtable_slot(vtable_va, slot, maxn=400):
    if slot<0 or slot>=maxn: return None
    return read_u32(vtable_va+4*slot)

# ---------------- C dump ----------------
lines=open(DUMP,encoding='latin1').read().split('\n')
N=len(lines)
fn_marker=re.compile(r'^//----- \(([0-9A-Fa-f]+)\)')
CC=r'(?:__thiscall|__cdecl|__stdcall|__fastcall|__usercall|__userpurge|__noreturn)'
sig_re=re.compile(r'\b'+CC+r'\b[\w\s\*&:<>]*?\b([A-Za-z_]\w*(?:::[A-Za-z_~]\w*)*)\s*\(')

markers=[i for i,l in enumerate(lines) if fn_marker.match(l)]
spans={}
addr_of_sub={}      # 'sub_XXXXXX' -> addr (marker addr str)
addr_of_name={}
for k,mi in enumerate(markers):
    end=markers[k+1] if k+1<len(markers) else N
    addr=fn_marker.match(lines[mi]).group(1).upper()
    spans[addr]=(mi,end)
    arr='%06X'%int(addr,16)
    addr_of_sub['sub_'+addr.lstrip('0')]=addr
    addr_of_name['sub_'+addr.lstrip('0')]=addr
    for j in range(mi+1,min(mi+16,end)):
        m=sig_re.search(lines[j])
        if m:
            nm=m.group(1)
            addr_of_name[nm]=addr
            addr_of_name[nm.split('::')[-1]]=addr
            break
    addr_of_sub['sub_'+addr.lstrip('0')]=addr

def fn_name(addr):
    mi,end=spans[addr]
    for j in range(mi+1,min(mi+16,end)):
        m=sig_re.search(lines[j])
        if m: return m.group(1)
    return 'sub_'+addr.lstrip('0')

def resolve_subkey(key):
    """'sub_A1B370' or 'sub_00A1B370' -> '00A1B370'"""
    a=addr_of_name.get(key) or addr_of_sub.get(key)
    if a: return a
    h=key[4:].lstrip('0')
    for cand in spans:
        if cand.lstrip('0')==h: return cand
    return None

VTABLES={
    'CLogicLayer_Game':0x10B00D4,
    'CLogicLayer_GamePractice':0x10AD484,
    'CLogicLayer_GamePlayGround':0x10ACF9C,
}

DISPATCH={
    '00A25300':('CLogicLayer_Game','CLogicLayer_Game'),
    '00989D30':('CLogicLayer_GamePractice','CLogicLayer_GamePractice'),
    '00979E30':('CLogicLayer_GamePlayGround','CLogicLayer_GamePlayGround'),
    '00A4BE60':('RecvGame_sub_A4BE60',None),
    '00A60CD0':('CLogicLayer_VSLobby',None),
    '00A28430':('Dispatch_sub_A28430',None),
}
EXCLUDED={
    '00A64710':'VL minigame sub-type switch (T_MSG_VL_MINIGAME_*); not a packet dispatcher',
    '00A65600':'VL minigame sub-type switch (T_MSG_VL_MINIGAME_*); not a packet dispatcher',
}

CASE_RE=re.compile(r'^\s*case\s+(0x[0-9A-Fa-f]+|\d+)[uU]?\s*:')
DEF_RE=re.compile(r'^\s*default\s*:')
SWITCH_RE=re.compile(r'\bswitch\s*\(')
SUBASSIGN_RE=re.compile(r'\b(\w+)\s*-=\s*(0x[0-9A-Fa-f]+|\d+)')
CALL_RE=re.compile(r'\b(sub_[0-9A-Fa-f]{6})\s*\(')
# any indirect call with a numeric vtable offset:  ... + 368))(...)
VCALL_OFF_RE=re.compile(r'\+\s*(\d+)\s*\)\s*\)\s*\(')
VCALL_OFF_RE2=re.compile(r'\+\s*(\d+)\s*\)\s*\)\s*\(')


GOTO_RE=re.compile(r'\bgoto\s+(LABEL_\d+)\s*;')
def label_body(addr, label):
    """lines from label: to the next enclosing close (approx next label or '}') limited."""
    mi,end=spans[addr]
    for j in range(mi,end):
        if lines[j].strip()==label+':':
            body=[]; d=0
            for k in range(j+1,end):
                lk=strip_comment(lines[k])
                if lk.strip().startswith('LABEL_') and lk.strip().endswith(':'):
                    break
                body.append(lk)
                # stop when depth back to 0 after some lines and we see a branch-out
                if re.search(r'\b(goto|return)\b',lk) and d==0 and len(body)>1:
                    break
                d+=lk.count('{')-lk.count('}')
                if len(body)>60: break
            return body
    return []

def strip_comment(l):
    return l.split('//')[0]

def extract_switch_var(l):
    """given a line containing 'switch (', return inner expr with casts stripped."""
    i=l.find('switch')
    p=l.find('(',i)
    if p<0: return None
    depth=0; q=p
    while q<len(l):
        if l[q]=='(': depth+=1
        elif l[q]==')':
            depth-=1
            if depth==0: break
        q+=1
    inner=l[p+1:q]
    # strip casts like (__int16) / (unsigned __int16)
    inner=re.sub(r'\([^()]*\)','',inner)
    ids=re.findall(r'[A-Za-z_]\w*',inner)
    return ids[-1] if ids else None

def _stmt_vcall(s):
    """Return (off) if the line is a statement-level indirect vtable call,
    i.e. the indirect call is the whole statement (not the RHS of an assignment)."""
    if '(*(void' not in s and '(*(int' not in s and '(*(_DWORD' not in s and '))(' not in s:
        return None
    # statement-level if the leading token is '(*(', optionally after 'return '
    t=s.lstrip()
    if t.startswith('return '):
        t=t[7:].lstrip()
    if not t.startswith('(*( '):
        if not t.startswith('(*(void') and not t.startswith('(*(int') and not t.startswith('(*(_DWORD'):
            return None
    m=VCALL_OFF_RE.search(s)
    return int(m.group(1)) if m else None

def _resolve_off(off, vtable_va, tag='vcall'):
    slot=off//4
    if vtable_va:
        va=vtable_slot(vtable_va,slot)
        if va:
            key='sub_%06X'%va
            a=resolve_subkey(key)
            if a:
                return fn_name(a), '%s+%d slot%d -> %s'%(tag,off,slot,key)
            return key, '%s+%d slot%d'%(tag,off,slot)
    return '%s+%d'%(tag,off), '%s+%d'%(tag,off)

def handler_in(body, vtable_va):
    """Handler inside a case body (comment-stripped lines).
    Takes the FIRST statement-level call: a direct `sub_XXXXXX(...)` statement
    or a statement-level indirect vtable call.  (Later calls in the body are
    forwarding to helper/factory objects, not the dispatch target.)"""
    for l in body:
        s=l.strip()
        if not s: continue
        # statement-level direct call: optional assignment to nothing, starts with sub_
        m=re.match(r'^(?:return\s+)?(sub_[0-9A-Fa-f]{6})\s*\(', s)
        if m:
            return m.group(1), 'call'
        # statement-level indirect call
        off=_stmt_vcall(s)
        if off is not None:
            return _resolve_off(off, vtable_va)
    # fallback: any direct call in a non-control line (e.g. `x = sub_XXX(`)
    for l in body:
        s=l.strip()
        if not s or s.startswith(('if ','else ','while ','for ')): continue
        mc=CALL_RE.search(s)
        if mc:
            return mc.group(1), 'call'
    return None,None

def parse_dispatcher(addr, target_var, vtable_va):
    """parse a dispatcher: handles nested switches and if/else equality chains."""
    mi,end=spans[addr]
    res=[]
    # build switch info: scan sequentially, maintain stack of {open_line, var, base}
    # We do a simpler line-based scan with brace depth.
    depth=0
    # pending relative assignments at each depth: track stack so scope pops correctly
    base_at_depth=[{}]   # stack of dicts keyed by depth
    # find function body start
    j=mi
    while j<end and 'switch' not in lines[j] and '{' not in lines[j]: j+=1
    # track: current active switch var & base & body depth
    sw_stack=[]
    i=mi
    # determine function opening brace depth baseline = 0
    while i<end:
        raw=lines[i]; l=strip_comment(raw)
        # detect switch
        if 'switch' in l:
            var=extract_switch_var(l)
            base=0
            # look backwards up to 6 lines for `var -= N`
            for b in range(max(mi,i-6),i):
                m=SUBASSIGN_RE.search(strip_comment(lines[b]))
                if m and m.group(1)==var:
                    base=int(m.group(2),0)
            sw_stack.append({'var':var,'base':base,'body_depth':None,'pending':True})
        # determine depth increments
        o=l.count('{'); c=l.count('}')
        if sw_stack and sw_stack[-1]['pending'] and o:
            sw_stack[-1]['pending']=False
            sw_stack[-1]['body_depth']=depth+1
        # case label?
        if sw_stack and sw_stack[-1]['body_depth'] is not None and depth==sw_stack[-1]['body_depth']:
            mc=CASE_RE.match(raw)
            if mc:
                num=int(mc.group(1),0)
                sw=sw_stack[-1]
                op=(num+sw['base']) if sw['var']==target_var else None
                # gather body
                body=[]
                d2=depth
                k=i+1
                seen_stmt=False
                while k<end:
                    lk=strip_comment(lines[k])
                    if d2==depth and (CASE_RE.match(lines[k]) or DEF_RE.match(lines[k])):
                        if seen_stmt: break
                        # stacked case label: skip it, keep collecting shared body
                        k+=1; continue
                    if d2<depth: break
                    if d2==depth and re.search(r'^\s*(break|return)\b',lk):
                        break
                    if lk.strip():
                        seen_stmt=True
                    body.append(lk)
                    d2+=lk.count('{')-lk.count('}')
                    k+=1
                if op is not None:
                    h,detail=handler_in(body, vtable_va)
                    if h is None:
                        mg=None
                        for bl in body:
                            mm=GOTO_RE.search(bl)
                            if mm: mg=mm.group(1); break
                        if mg:
                            lb=label_body(addr,mg)
                            h,detail=handler_in(lb, vtable_va)
                            if h is not None:
                                detail=(detail or '')+' via goto '+mg
                            else:
                                h=mg; detail='goto '+mg
                    res.append({'opcode':op,'case':num,'base':sw['base'],'handler':h,'detail':detail})
        depth+=o-c
        # pop switches whose body depth passed
        while sw_stack and sw_stack[-1]['body_depth'] is not None and depth < sw_stack[-1]['body_depth']:
            sw_stack.pop()
        i+=1
    return res

# ---- if/else equality dispatchers for Game (20005/20006 etc.) ----
def parse_if_eq(addr, target_var, vtable_va):
    mi,end=spans[addr]
    res=[]
    eq=re.compile(r'\b'+re.escape(target_var)+r'\b\s*==\s*(0x[0-9A-Fa-f]+|\d+)')
    for i in range(mi,end):
        l=strip_comment(lines[i])
        if 'if' not in l and 'else' not in l: continue
        for m in eq.finditer(l):
            val=int(m.group(1),0)
            if val<100 or val>40000: continue
            body=[]
            for k in range(i,min(i+8,end)):
                body.append(strip_comment(lines[k]))
            # 1st pass: immediate body only (direct call preferred)
            h,detail=handler_in(body, vtable_va)
            if h is None or (detail or '').startswith('vcall'):
                # try a direct call anywhere in the immediate body
                direct=None
                for bl in body:
                    mc=CALL_RE.search(bl)
                    if mc:
                        direct=mc.group(1); break
                if direct is not None:
                    h,detail=direct,'call'
                else:
                    # fall back to referenced labels
                    merged=list(body)
                    for bl in body:
                        gm=GOTO_RE.search(bl)
                        if gm:
                            merged+=label_body(addr,gm.group(1))
                        lm=re.search(r'^\s*(LABEL_\d+)\s*:',bl)
                        if lm:
                            merged+=label_body(addr,lm.group(1))
                    h,detail=handler_in(merged, vtable_va)
            res.append({'opcode':val,'case':val,'base':0,'handler':h,'detail':(detail or '')+'(if==)'})
    return res

def parse_goto_condition_eq(addr, variable, label):
    """Recover equality-guarded goto edges missed by the case/if-only parser.

    Hex-Rays often lowers a relay edge to `if (v8 == N) goto LABEL_X;` with
    the condition split over adjacent lines. Keep these entries explicitly
    labelled as conditional relays; this does not expand relational ranges.
    """
    mi, end = spans[addr]
    result = []
    num = r'(0x[0-9A-Fa-f]+|\d+)'
    for i in range(mi, end):
        if 'goto ' + label not in lines[i]:
            continue
        cond = []
        j = i
        while j >= mi and i - j < 12:
            text = strip_comment(lines[j])
            cond.append(text)
            if re.search(r'\bif\s*\(', text):
                break
            if j < i and (';' in text or 'goto ' in text or text.strip() == '}'):
                cond = []
                break
            j -= 1
        joined = ' '.join(cond)
        pattern = re.compile(r'\b' + re.escape(variable) + r'\s*==\s*' + num)
        for m in pattern.finditer(joined):
            op = int(m.group(1), 0)
            result.append({'opcode': op, 'case': op, 'base': 0,
                           'handler': 'vcall+172',
                           'detail': 'vcall+172 via goto ' + label + ' (if==)'})
        # Include bounded, exclusive/inclusive unsigned-word ranges expressed
        # as `v8 > N && (unsigned __int16)v8 <= M`.
        range_re = re.compile(r'\bv8\s*>\s*(0x[0-9A-Fa-f]+|\d+)u?\s*&&\s*\(unsigned __int16\)v8\s*<=\s*(0x[0-9A-Fa-f]+|\d+)u?')
        for m in range_re.finditer(joined):
            lo, hi = int(m.group(1), 0) + 1, int(m.group(2), 0)
            for op in range(lo, hi + 1):
                result.append({'opcode': op, 'case': op, 'base': 0,
                               'handler': 'vcall+172',
                               'detail': 'vcall+172 via goto ' + label + ' (if-range)'})
    return result


def resolve_vcall_multi(handler, vtables):
    """For a 'vcall+OFF' symbolic handler, resolve through each (name,vtable) pair."""
    if not handler or not str(handler).startswith('vcall+'):
        return None
    m=re.match(r'vcall\+(\d+)',handler)
    if not m: return None
    off=int(m.group(1)); slot=off//4
    res={}
    for nm,vt in vtables.items():
        va=vtable_slot(vt,slot)
        if va:
            key='sub_%06X'%va
            a=resolve_subkey(key)
            res[nm]=fn_name(a) if a else key
    return res

LAYER_VTABLES={'CLogicLayer_Game':VTABLES['CLogicLayer_Game'],
               'CLogicLayer_GamePractice':VTABLES['CLogicLayer_GamePractice'],
               'CLogicLayer_GamePlayGround':VTABLES['CLogicLayer_GamePlayGround']}

out={}
for addr,(label,cls) in DISPATCH.items():
    if addr not in spans: continue
    vtable_va=VTABLES.get(cls) if cls else None
    if addr in ('00989D30','00979E30'):
        tv='a2'; extra=[]
    elif addr=='00A25300':
        tv='v32'; extra=[]
    elif addr=='00A4BE60':
        tv='v2'; extra=[]
    elif addr=='00A60CD0':
        tv='v8'; extra=[]
    elif addr=='00A28430':
        tv='v21'; extra=['v14']
    else:
        tv=None; extra=[]
    entries=parse_dispatcher(addr,tv,vtable_va)
    entries+=parse_if_eq(addr,tv,vtable_va)
    if addr=='00A60CD0':
        goto_edges=parse_goto_condition_eq(addr, tv, 'LABEL_133')
        goto_ops={e['opcode'] for e in goto_edges}
        # The generic short-window if parser can bleed into a later switch
        # body. If the exact same equality guards a goto to LABEL_133, that
        # immediate edge is authoritative; discard its spurious direct-call
        # candidate (notably opcode 6300) and label the edge explicitly.
        entries=[e for e in entries if not (
            e.get('opcode') in goto_ops and e.get('handler') != 'vcall+172'
            and '(if==)' in (e.get('detail') or ''))]
        for e in entries:
            if e.get('opcode') in goto_ops and e.get('handler')=='vcall+172':
                e['detail']='vcall+172 via goto LABEL_133 (if==)'
        entries+=goto_edges
    for ev in extra:
        entries+=parse_dispatcher(addr,ev,vtable_va)
        entries+=parse_if_eq(addr,ev,vtable_va)
    seen=set(); uniq=[]
    for e in entries:
        k=(e['opcode'],e['handler'])
        if k in seen: continue
        seen.add(k); uniq.append(e)
    uniq.sort(key=lambda x:(x['opcode'],str(x['handler'])))
    if addr=='00A28430':
        for e in uniq:
            rm=resolve_vcall_multi(e.get('handler'),LAYER_VTABLES)
            if rm:
                e['handler_resolved']=rm
    out[addr]={'label':label,'fn':fn_name(addr),
               'vtable':('0x%X'%vtable_va) if vtable_va else None,
               'switch_var':[tv]+extra,'entries':uniq}

json.dump(out,open('analysis/recv_dispatch_v2.json','w'),indent=1)
for a,d in out.items():
    nh=sum(1 for e in d['entries'] if not e['handler'])
    vc=sum(1 for e in d['entries'] if e['detail'] and 'vcall' in e['detail'])
    print("%s %-28s entries=%3d  no-handler=%d  vcalls=%d"%(a,d['label'],len(d['entries']),nh,vc))
print("excluded:",EXCLUDED)
