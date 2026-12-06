#!/usr/bin/env python3
import os as _os, sys, json, re
HERE = _os.path.dirname(_os.path.abspath(__file__))
sys.path.insert(0, HERE)
from collections import defaultdict
from cparse import FUNCS, BODIES, ADDR2IDX, parse_locals, find_calls, split_args, parse_int, eval_len_expr, eval_stack_expr
from switchwalk import tokenize_stmts, strip_comments

# Load Traditional Chinese text table from text_data.pak
T_TABLE = {}
_tpath = _os.path.join(HERE, 'extracted', 'text_data', 'text.txt.utf8')
if _os.path.exists(_tpath):
    with open(_tpath, encoding='utf-8', errors='replace') as f:
        for line in f:
            line = line.rstrip('\r\n')
            if '\t' in line:
                k, v = line.split('\t', 1)
                T_TABLE[k] = v

STR_RE = re.compile(r'"((?:[^"\\]|\\.)*)"')

with open(_os.path.join(HERE, 'xrefs.json')) as _f:
    XREFS = json.load(_f)

def addr_of_idx(idx):
    return int(FUNCS[idx]['addr'], 16)

CALLERS_BY_IDX = defaultdict(set)
for caller_idx_s, callee_list in enumerate(XREFS):
    if not isinstance(callee_list, list):
        continue
    for entry in callee_list:
        # xrefs.json format check below
        pass

def type_size(t):
    t = re.sub(r'\b(const|volatile|struct|class)\b', '', t).strip()
    is_ptr = '*' in t
    base = t.replace('*', '').strip()
    if not base or base == 'void':
        return 1 if is_ptr else 4
    if '_OWORD' in base or '__int128' in base: return 16
    if '__int64' in base or base == 'double': return 8
    if '__int16' in base or base in ('short', 'WORD', '_WORD', 'u_short', 'wchar_t') or 'unsigned __int16' in base: return 2
    if re.search(r'(_BYTE|__int8\b|\bchar\b|\bbool\b)', base): return 1
    return 4

def get_params(clean):
    sig = clean[:clean.find('{')]
    pstr = sig[sig.find('(')+1:sig.rfind(')')]
    pnames = []
    ptypes = {}
    for p in split_args(pstr):
        p = re.sub(r'@<[^>]+>', '', p).strip()
        if not p or p == 'void': continue
        m = re.search(r'([A-Za-z_]\w*)\s*(?:\[\d*\])?$', p)
        if m:
            nm = m.group(1)
            pnames.append(nm)
            ptypes[nm] = p[:m.start(1)].strip()
    return pnames, ptypes

def strip_casts(e):
    e = e.strip()
    while True:
        # remove leading C casts like (char *), (_DWORD *), (int), (const void *)
        m = re.match(r'^\(\s*(?:const\s+)?(?:unsigned\s+|signed\s+)?(?:__int\d+|char|short|int|long|float|double|void|_DWORD|_BYTE|_WORD|size_t|bool)\s*\**\s*\)\s*', e)
        if m:
            e = e[m.end():].strip()
            continue
        if e.startswith('(') and e.endswith(')'):
            d = 0; ok = True
            for i, ch in enumerate(e):
                if ch == '(': d += 1
                elif ch == ')':
                    d -= 1
                    if d == 0 and i < len(e)-1: ok = False; break
            if ok:
                e = e[1:-1].strip()
                continue
        break
    return e

def eval_ptr_expr(expr, ptr_env, ptypes, locs):
    """Return (base_var, byte_offset) if expr points into payload/buffer.
    byte_offset may be int or symbolic str."""
    raw = expr.strip()
    # peel outer parens that wrap a cast expression like ((_WORD *)a2 + 4)
    while raw.startswith('((') and raw.endswith(')'):
        d = 0; ok = True
        for i, ch in enumerate(raw):
            if ch == '(': d += 1
            elif ch == ')':
                d -= 1
                if d == 0 and i < len(raw)-1: ok = False; break
        if ok: raw = raw[1:-1].strip()
        else: break
    cast_m = re.match(r'^\(\s*(?:const\s+)?([A-Za-z_][A-Za-z0-9_ ]*?)\s*\*\s*\)', raw)
    elem_override = type_size(cast_m.group(1)) if cast_m else None
    e = strip_casts(raw)

    # handle + offset at top level (rightmost + or - not inside parens/brackets)
    depth = 0
    for i in range(len(e)-1, -1, -1):
        ch = e[i]
        if ch in ')]': depth += 1
        elif ch in '([': depth -= 1
        elif ch in '+-' and depth == 0:
            if ch == '-' and i > 0 and e[i-1] == '>': continue
            if i == 0: break
            j = i - 1
            while j >= 0 and e[j] == ' ': j -= 1
            if j < 0 or e[j] in '(,+-*/': continue
            left = e[:i].strip()
            right = e[i+1:].strip()
            # determine element size of left pointer expression
            esz = elem_override
            if esz is None:
                le = strip_casts(left)
                m_arr = re.match(r'^([A-Za-z_]\w*)\s*\[', le)
                base_nm = m_arr.group(1) if m_arr else le
                if base_nm in ptypes:
                    pt = ptypes[base_nm]
                    esz = (1 if re.search(r'(_BYTE|__int8|\bchar\b|unsigned __int8)', pt) else type_size(pt)) if '*' in pt else 1
                elif base_nm in locs:
                    lt = locs[base_nm]['type']
                    esz = 1 if re.search(r'(_BYTE|__int8|\bchar\b|unsigned __int8)', lt) else type_size(lt)
                else:
                    # Hex-Rays default pointer arithmetic on unknown cursor types (void*/int) is char* in casts;
                    esz = 4
            rv = parse_int(right)
            if rv is None and right in locs:
                # variable index -> symbolic
                base = eval_ptr_expr(left, ptr_env, ptypes, locs)
                if base:
                    b, o = base
                    delta = f"{'+' if ch=='+' else '-'}{right}*{esz}"
                    return (b, o + int(delta[1:].split('*')[0] or 0) if False else (f"{o}{delta}" if o != 0 else delta.lstrip('+')))
                return None
            if rv is not None:
                base = eval_ptr_expr(left, ptr_env, ptypes, locs)
                if base:
                    b, o = base
                    dlt = rv * esz * (1 if ch == '+' else -1)
                    if isinstance(o, int):
                        return (b, o + dlt)
                    return (b, f"{o}{'+' if dlt>=0 else ''}{dlt}")
            # right could be strlen(...) + 1 etc.
            if 'strlen' in right:
                base = eval_ptr_expr(left, ptr_env, ptypes, locs)
                if base:
                    b, o = base
                    return (b, f"{o}+{right}" if o != 0 else right)
            return None

    # array subscript p[K]
    m = re.match(r'^([A-Za-z_]\w*)\s*\[([^\]]+)\]$', e)
    if m:
        nm, idx_s = m.group(1), m.group(2).strip()
        if nm in ptr_env:
            base, o = ptr_env[nm]
            esz = elem_override
            if esz is None:
                pt = ptypes.get(nm) or (locs.get(nm, {}).get('type') if nm in locs else None) or 'int'
                esz = (1 if re.search(r'(_BYTE|__int8|\bchar\b|unsigned __int8)', pt) else type_size(pt)) if '*' in pt else 1
            iv = parse_int(idx_s)
            if iv is not None:
                if isinstance(o, int): return (base, o + iv * esz)
                return (base, f"{o}+{iv*esz}")
            return (base, f"{o}+{idx_s}*{esz}")
        return None

    m = re.match(r'^&?\s*([A-Za-z_]\w*)$', e)
    if m and m.group(1) in ptr_env:
        return ptr_env[m.group(1)]
    return None

def deref_width(lhs_rhs):
    """Given rhs of assignment `lhs = rhs`, determine deref width if rhs is a pointer dereference."""
    r = lhs_rhs.strip()
    m = re.match(r'^\*\s*\(\s*(?:const\s+)?([A-Za-z_][A-Za-z0-9_ ]*?)\s*\*\s*\)', r)
    if m:
        return type_size(m.group(1)), m.group(1)
    if r.startswith('*'):
        return None, None
    return 0, None  # not a deref

def extract_strings_with_text(clean):
    out = []
    for s in dict.fromkeys(STR_RE.findall(clean)):
        if s in T_TABLE:
            out.append(f'{s}="{T_TABLE[s]}"')
        elif len(s) >= 3 and not s.startswith('%'):
            out.append(s)
    return out

# ---------------- S->C reader analysis ----------------
_READER_MEMO = {}
def analyze_tcp_reader(idx, buf_param=None, len_param=None, depth=0, seen=None):
    mk = (idx, buf_param)
    if depth > 0 and mk in _READER_MEMO:
        return _READER_MEMO[mk]
    res = _analyze_tcp_reader_impl(idx, buf_param, len_param, depth, seen)
    if depth > 0:
        _READER_MEMO[mk] = res
    return res

def _analyze_tcp_reader_impl(idx, buf_param=None, len_param=None, depth=0, seen=None):
    if seen is None: seen = set()
    body = BODIES[idx]
    locs = parse_locals(body)
    clean = strip_comments(body)
    pnames, ptypes = get_params(clean)
    if not pnames:
        return {'addr': FUNCS[idx]['addr'], 'sig': FUNCS[idx]['sig'].split('\n')[0], 'buf_param': None, 'reads': [], 'min_len_needed': 0, 'strings': extract_strings_with_text(clean), 'msg_calls': []}
    if buf_param is None:
        # heuristic: pointer param before length param (last two params usually)
        ptr_ps = [p for p in pnames if p != 'this' and '*' in ptypes.get(p, '')]
        buf_param = ptr_ps[0] if ptr_ps else (pnames[-2] if len(pnames) >= 2 else pnames[-1])
    base0 = f"@{FUNCS[idx]['addr']}:{buf_param}"

    ptr_init = {buf_param: (base0, 0)}
    for k, v in locs.items():
        ptypes.setdefault(k, v['type'] + ('*' if v['arr'] else ''))

    strings = extract_strings_with_text(clean)
    msg_calls = re.findall(r'\bsub_55F230\s*\([^;]+', clean)

    # collect uses of each local var after read (stores to this+X, comparisons, calls)
    uses = defaultdict(list)
    for m in re.finditer(r'\*\s*\([^)]*\)\s*\(([^)]+)\)\s*=\s*(v\d+|Src|result)\b', clean):
        uses[m.group(2)].append(f"store->{m.group(1).strip()}")
    for m in re.finditer(r'\((?:this|v\d+)\s*\+\s*(\d+)\)\s*=\s*(v\d+)\b', clean):
        uses[m.group(2)].append(f"store->this+{m.group(1)}")
    for m in re.finditer(r'\bif\s*\(\s*(v\d+)\s*(==|!=|<=|>=|<|>)\s*([^)]+)\)', clean):
        uses[m.group(1)].append(f"cmp {m.group(2)} {m.group(3).strip()[:30]}")
    for m in re.finditer(r'switch\s*\(\s*(v\d+)\s*\)', clean):
        uses[m.group(1)].append('switch')

    def mmax(a, b):
        if isinstance(a, int) and isinstance(b, int): return max(a, b)
        return a if isinstance(a, str) else b

    DEREF_CAST_RE = re.compile(r'\*\s*\(\s*(?:const\s+)?([A-Za-z_][A-Za-z0-9_ ]*?)\s*\*\s*\)\s*')
    def scan_expr_reads(expr, ptr_env, conds, loop_ctx):
        found = []
        # *(cast*)subexpr
        for m in DEREF_CAST_RE.finditer(expr):
            w = type_size(m.group(1))
            rest = expr[m.end():]
            # take balanced atom: ident, ident+K, (expr), ident[K]
            if rest.startswith('('):
                dd = 0; cut = 0
                for ci, ch in enumerate(rest):
                    if ch == '(': dd += 1
                    elif ch == ')':
                        dd -= 1
                        if dd == 0: cut = ci + 1; break
                atom = rest[:cut]
            else:
                ma = re.match(r'^&?[A-Za-z_]\w*(?:\s*\[[^\]]+\]|\s*[+\-]\s*(?:0x[0-9A-Fa-f]+|\d+))?', rest)
                atom = ma.group(0) if ma else rest
            pe = eval_ptr_expr(atom, ptr_env, ptypes, locs)
            if pe:
                found.append({'base': pe[0], 'off': pe[1], 'width': w, 'kind': 'expr_deref',
                              'dst': f"expr:{m.group(0)}{atom}", 'cond': list(conds), 'loop': list(loop_ctx), 'fn': FUNCS[idx]['addr']})
        # *ident (not preceded by '*' or '(' cast already matched)
        for m in re.finditer(r'(?<![*\w)])\*\s*([A-Za-z_]\w*)\b', expr):
            nm = m.group(1)
            if nm in ptr_env:
                b, o = ptr_env[nm]
                pt = ptypes.get(nm, 'int*')
                w = (1 if re.search(r'(_BYTE|__int8|\bchar\b|unsigned __int8)', pt) else type_size(pt)) if '*' in pt else 4
                found.append({'base': b, 'off': o, 'width': w, 'kind': 'expr_deref',
                              'dst': f"expr:*{nm}", 'cond': list(conds), 'loop': list(loop_ctx), 'fn': FUNCS[idx]['addr']})
        # ident[K] reads where ident is in ptr_env
        for m in re.finditer(r'\b([A-Za-z_]\w*)\s*\[([^\]]+)\]', expr):
            nm = m.group(1)
            if nm in ptr_env:
                pe = eval_ptr_expr(m.group(0), ptr_env, ptypes, locs)
                if pe:
                    pt = ptypes.get(nm, 'int*')
                    w = (1 if re.search(r'(_BYTE|__int8|\bchar\b|unsigned __int8)', pt) else type_size(pt)) if '*' in pt else 4
                    found.append({'base': pe[0], 'off': pe[1], 'width': w, 'kind': 'expr_idx',
                                  'dst': f"expr:{m.group(0)}", 'cond': list(conds), 'loop': list(loop_ctx), 'fn': FUNCS[idx]['addr']})
        # dedupe within expr
        uniq = []
        seen_k = set()
        for f in found:
            k = (f['off'], f['width'])
            if k not in seen_k:
                seen_k.add(k); uniq.append(f)
        return uniq

    def walk(nodes, ptr_env, conds, loop_ctx, max_off):
        reads = []
        for nd in nodes:
            kind = nd[0]
            if kind == 'stmt':
                st = nd[1].strip()
                # scan call arguments / return expressions for inline derefs (assignments handled below)
                if not re.match(r'^[A-Za-z_][A-Za-z0-9_\[\]\*\s]*=[^=]', st) or st.startswith('return'):
                    for er in scan_expr_reads(st, ptr_env, conds, loop_ctx):
                        reads.append(er)
                        if isinstance(er['off'], int) and isinstance(er['width'], int):
                            max_off = mmax(max_off, er['off'] + er['width'])
                # pointer increments: p += N; p = (char*)p + N; ++p; p++
                m_inc = re.match(r'^([A-Za-z_]\w*)\s*\+=\s*(.+)$', st)
                if m_inc and m_inc.group(1) in ptr_env:
                    b, o = ptr_env[m_inc.group(1)]
                    rv = parse_int(m_inc.group(2))
                    pt = ptypes.get(m_inc.group(1), 'int*')
                    esz = (1 if re.search(r'(_BYTE|__int8|\bchar\b|unsigned __int8)', pt) else type_size(pt)) if '*' in pt else 1
                    nv = (o + rv*esz) if (rv is not None and isinstance(o, int)) else f"{o}+{m_inc.group(2)}"
                    ptr_env[m_inc.group(1)] = (b, nv)
                    if isinstance(nv, int): max_off = mmax(max_off, nv)
                    continue
                m_pp = re.match(r'^(?:\+\+([A-Za-z_]\w*)|([A-Za-z_]\w*)\+\+)$', st)
                if m_pp:
                    nm = m_pp.group(1) or m_pp.group(2)
                    if nm in ptr_env:
                        b, o = ptr_env[nm]
                        ptr_env[nm] = (b, o + 1 if isinstance(o, int) else f"{o}+1")
                    continue

                # memcpy(dst, src, N) / qmemcpy / strcpy / strncpy
                m_mc = re.match(r'^(?:[A-Za-z_]\w*\s*=\s*)?(memcpy|qmemcpy|strcpy|strncpy|strcat)\s*\((.*)\)$', st)
                if m_mc:
                    fn = m_mc.group(1)
                    args = split_args(m_mc.group(2))
                    if len(args) >= 2:
                        srcp = eval_ptr_expr(args[1], ptr_env, ptypes, locs)
                        if srcp:
                            b, o = srcp
                            if fn in ('memcpy', 'qmemcpy') and len(args) >= 3:
                                w = parse_int(args[2])
                                if w is None: w = eval_len_expr(args[2], locs)
                                if w is None: w = f"dyn({args[2]})"
                            elif fn == 'strncpy' and len(args) >= 3:
                                wv = parse_int(args[2])
                                w = f"strz(max {wv})" if wv is not None else f"strz({args[2]})"
                            else:
                                w = "strz"
                            reads.append({'base': b, 'off': o, 'width': w, 'kind': fn,
                                          'dst': args[0].strip(), 'cond': list(conds), 'loop': list(loop_ctx), 'fn': FUNCS[idx]['addr']})
                            if isinstance(o, int) and isinstance(w, int): max_off = mmax(max_off, o + w)
                            # advance matching pointer if used later? Hex-Rays emits explicit Src += N after memcpy

                # helper calls taking payload pointer (nested struct readers)
                if depth < 2:
                    for m in re.finditer(r'\b(sub_[0-9A-Fa-f]{6,8})\s*\(', st):
                        nm = m.group(1)
                        i = m.end(); d = 1
                        while i < len(st) and d > 0:
                            if st[i] == '(': d += 1
                            elif st[i] == ')': d -= 1
                            i += 1
                        hargs = split_args(st[m.end():i-1])
                        for ai, ha in enumerate(hargs):
                            hp = eval_ptr_expr(ha, ptr_env, ptypes, locs)
                            if hp and (ai > 0 or not (pnames and pnames[0] == 'this')):  # skip this
                                ha_addr = nm[4:].upper().zfill(8)
                                if ha_addr in ADDR2IDX and ha_addr not in seen:
                                    sub = analyze_tcp_reader(ADDR2IDX[ha_addr], buf_param=None, depth=depth+1, seen=seen | {FUNCS[idx]['addr']})
                                    for sr in sub['reads']:
                                        if isinstance(sr['off'], int) and isinstance(hp[1], int):
                                            r2 = dict(sr)
                                            r2['off'] = hp[1] + sr['off']
                                            r2['via'] = ha_addr
                                            r2['cond'] = list(conds) + sr['cond']
                                            r2['loop'] = list(loop_ctx) + sr['loop']
                                            reads.append(r2)
                                            if isinstance(r2['width'], int): max_off = mmax(max_off, r2['off'] + r2['width'])
                                break

                # assignments: lhs = rhs
                m_asg = re.match(r'^(.+?)\s*=\s*(.+)$', st)
                if m_asg and '==' not in st:
                    lhs, rhs = m_asg.group(1).strip(), m_asg.group(2).strip()
                    # check if rhs is pointer expression into payload
                    pe = eval_ptr_expr(rhs, ptr_env, ptypes, locs)
                    w, ct = deref_width(rhs)
                    lhs_is_ptr = '*' in ptypes.get(lhs, '') or (lhs in locs and ('*' in locs[lhs]['type'] or locs[lhs]['arr']))
                    rhs_is_arr = bool(re.match(r'^([A-Za-z_]\w*)\s*\[[^\]]+\]$', strip_casts(rhs)))
                    if pe and w == 0 and not rhs.startswith('*') and (lhs_is_ptr or not rhs_is_arr):
                        # pure pointer assignment (unless it's an integer array element read)
                        if re.match(r'^[A-Za-z_]\w*$', lhs) and not rhs_is_arr:
                            ptr_env[lhs] = pe
                            if isinstance(pe[1], int): max_off = mmax(max_off, pe[1])
                            continue
                    # deref read: vX = *p  OR  vX = *(_DWORD *)p  OR  vX = p[K]
                    if w is None:  # starts with '*' without explicit cast
                        inner = strip_casts(rhs[1:])
                        pe2 = eval_ptr_expr(inner, ptr_env, ptypes, locs)
                        if pe2:
                            b, o = pe2
                            # width from lhs local type
                            lw = 4
                            inm = re.match(r'^([A-Za-z_]\w*)$', inner)
                            if inm:
                                pt2 = ptypes.get(inm.group(1), '')
                                if re.search(r'(_BYTE|__int8|\bchar\b|unsigned __int8)\s*\*', pt2): lw = 1
                                elif re.search(r'(__int16|short)\s*\*', pt2): lw = 2
                            if lhs in locs and not locs[lhs]['arr']:
                                # keep lhs scalar size only if consistent (char/short/int)
                                lw2 = type_size(locs[lhs]['type'])
                                if inm and pt2 and '*' in pt2:
                                    pass
                                else:
                                    lw = lw2
                            if isinstance(o, int) and isinstance(lw, int): max_off = mmax(max_off, o + lw)
                            reads.append({'base': b, 'off': o, 'width': lw, 'kind': 'read',
                                          'dst': lhs, 'cond': list(conds), 'loop': list(loop_ctx), 'fn': FUNCS[idx]['addr'],
                                          'uses': uses.get(lhs, [])[:6]})
                            continue
                    elif w > 0:
                        tmp = rhs.lstrip()
                        if tmp.startswith('*('):
                            dd = 0; cut = 0
                            for ci, ch in enumerate(tmp[1:], start=1):
                                if ch == '(': dd += 1
                                elif ch == ')':
                                    dd -= 1
                                    if dd == 0:
                                        cut = ci + 1; break
                            inner = tmp[cut:].strip()
                        else:
                            inner = tmp[1:].strip()
                        pe2 = eval_ptr_expr(inner, ptr_env, ptypes, locs)
                        if pe2:
                            b, o = pe2
                            if isinstance(o, int): max_off = mmax(max_off, o + w)
                            reads.append({'base': b, 'off': o, 'width': w, 'kind': 'read_cast',
                                          'dst': lhs, 'cond': list(conds), 'loop': list(loop_ctx), 'fn': FUNCS[idx]['addr'],
                                          'uses': uses.get(lhs, [])[:6]})
                            continue
                    # array read: vX = p[K] (not pointer assignment)
                    if not rhs.startswith('*'):
                        m_arr = re.match(r'^([A-Za-z_]\w*)\s*\[([^\]]+)\]$', strip_casts(rhs))
                        if m_arr and m_arr.group(1) in ptr_env:
                            pe3 = eval_ptr_expr(rhs, ptr_env, ptypes, locs)
                            if pe3:
                                b, o = pe3
                                nm = m_arr.group(1)
                                pt = ptypes.get(nm, 'int*')
                                aw = 1 if re.search(r'(_BYTE|__int8|\bchar\b|unsigned __int8)', pt) else type_size(pt)
                                if isinstance(o, int): max_off = mmax(max_off, o + aw)
                                reads.append({'base': b, 'off': o, 'width': aw, 'kind': 'read_idx',
                                              'dst': lhs, 'cond': list(conds), 'loop': list(loop_ctx), 'fn': FUNCS[idx]['addr'],
                                              'uses': uses.get(lhs, [])[:6]})
                                continue

                    # deref write into buffer? (rare for reader) e.g. *(_DWORD *)p = ... (skip)
            elif kind == 'if':
                cond = nd[1].strip()
                for er in scan_expr_reads(cond, ptr_env, conds, loop_ctx):
                    reads.append(er)
                    if isinstance(er['off'], int) and isinstance(er['width'], int):
                        max_off = mmax(max_off, er['off'] + er['width'])
                r1, m1, _e1 = walk(nd[2], dict(ptr_env), conds + [cond], loop_ctx, max_off)
                reads.extend(r1); max_off = mmax(max_off, m1)
                if nd[3]:
                    r2, m2, _e2 = walk(nd[3], dict(ptr_env), conds + [f"!({cond})"], loop_ctx, max_off)
                    reads.extend(r2); max_off = mmax(max_off, m2)
            elif kind == 'switch':
                for cv, cnodes in nd[2]:
                    lbl = f"{nd[1]}=={cv}" if cv is not None else 'default'
                    r1, m1, _e1 = walk(cnodes, dict(ptr_env), conds + [f"switch({nd[1]}):{lbl}"], loop_ctx, max_off)
                    reads.extend(r1); max_off = mmax(max_off, m1)
            elif kind == 'loop':
                hdr = nd[2]
                for er in scan_expr_reads(hdr, ptr_env, conds, loop_ctx):
                    reads.append(er)
                    if isinstance(er['off'], int) and isinstance(er['width'], int):
                        max_off = mmax(max_off, er['off'] + er['width'])
                trip = None
                m = re.search(r';\s*([A-Za-z_]\w*)\s*<\s*([^;]+);', hdr)
                if m: trip = m.group(2).strip()
                else: trip = f"while({hdr})"
                env_before = dict(ptr_env)
                r1, m1, env_after = walk(nd[3], dict(ptr_env), conds, loop_ctx + [f"loop<{trip}>"], max_off)
                reads.extend(r1)
                ti = parse_int(str(trip)) if trip is not None else None
                for pk, (pb, po) in env_before.items():
                    if pk in env_after and env_after[pk][0] == pb:
                        ao = env_after[pk][1]
                        if isinstance(po, int) and isinstance(ao, int) and ao != po:
                            delta = ao - po
                            if ti is not None:
                                ptr_env[pk] = (pb, po + delta * ti)
                                max_off = mmax(max_off, po + delta * ti)
                            else:
                                ptr_env[pk] = (pb, f"{po}+{trip}*{delta}")
                                max_off = f"{max_off}+{trip}*{delta}" if isinstance(max_off, int) else max_off
                        elif isinstance(ao, str) and isinstance(po, int):
                            ptr_env[pk] = (pb, ao)
        return reads, max_off, ptr_env

    items = tokenize_stmts(clean[clean.find('{')+1:clean.rfind('}')])
    reads, max_off, _ = walk(items, ptr_init, [], [], 0)
    return {
        'addr': FUNCS[idx]['addr'],
        'sig': FUNCS[idx]['sig'].split('\n')[0],
        'buf_param': buf_param,
        'reads': reads,
        'min_len_needed': max_off,
        'strings': strings,
        'msg_calls': msg_calls,
    }


# ---------------- C->S writer analysis ----------------
def local_ebp_span(expr, locs):
    """Return (ebp_off, size_hint) if expr is &local / local array / &local[K] / local + K."""
    e = expr.strip()
    # &vN[K]
    m = re.match(r'^&\s*([A-Za-z_]\w*)\s*\[\s*([^\]]+)\s*\]$', e)
    if m and m.group(1) in locs:
        nm, ks = m.group(1), m.group(2)
        iv = parse_int(ks)
        if iv is not None:
            elem = locs[nm]['arr'] if locs[nm]['arr'] else None
            esz = type_size(locs[nm]['type']) if not locs[nm]['arr'] else type_size(locs[nm]['type'])
            return locs[nm]['ebp'] + iv * esz, locs[nm]['arr']
        return f"{locs[nm]['ebp']}+{ks}", None
    m = re.match(r'^&?\s*([A-Za-z_]\w*)\s*$', e)
    if m and m.group(1) in locs:
        nm = m.group(1)
        info = locs[nm]
        sz = info['arr'] * type_size(info['type']) if info['arr'] else type_size(info['type'])
        return info['ebp'], sz
    m = re.match(r'^&?\s*([A-Za-z_]\w*)\s*\+\s*(0x[0-9A-Fa-f]+|\d+)$', e)
    if m and m.group(1) in locs:
        nm = m.group(1)
        return locs[nm]['ebp'] + int(m.group(2), 0), None
    return None, None

def ptr_span(expr, locs):
    """Stack address of a pointer expression: only &local / &arr[K] / bare array / array+K.
    Never treats a scalar/pointer local's own slot (&v) as its pointee address."""
    e = expr.strip()
    if e.startswith('&'):
        return local_ebp_span(e, locs)
    m = re.match(r'^([A-Za-z_]\w*)', e)
    if m and m.group(1) in locs and locs[m.group(1)]['arr']:
        return local_ebp_span(e, locs)
    return None, None

def analyze_tcp_senders(idx):
    body = BODIES[idx]
    locs = parse_locals(body)
    clean = strip_comments(body)
    pnames, ptypes = get_params(clean)
    for k, v in locs.items():
        ptypes.setdefault(k, v['type'] + ('*' if v['arr'] else ''))
    strings = extract_strings_with_text(clean)

    # Precompute target stack windows for send buffers in this function
    buf_windows = []
    for _p, _cn, _a, _ls in find_calls(body, ('sub_C6E600', 'sub_C6E8E0')):
        if len(_a) < 3: continue
        be = eval_stack_expr(strip_casts(_a[2]), locs)
        if be is None:
            be, _ = ptr_span(strip_casts(_a[2]), locs)
        bl = eval_len_expr(_a[1], locs)
        if isinstance(be, int):
            hi = be + (bl if isinstance(bl, int) else 256)
            # merge with locals around be (cursor may start at a local preceding buf by up to 64B)
            buf_windows.append((be - 64, hi + 64))

    def in_window(dep):
        if not isinstance(dep, int): return True
        if not buf_windows: return False
        for lo, hi in buf_windows:
            if lo <= dep <= hi: return True
        return False

    # Simple constant/expr map for locals (for resolving field meanings)
    last_assign = {}

    def parse_deref_target(expr):
        """Parse `*(_DWORD *)p` / `*p` / `*p++` / `p[K]` -> (ptr_var, post_inc, cast_width)."""
        e = expr.strip()
        post = False
        if e.endswith('++'):
            post = True
            e = e[:-2].strip()
        if e.startswith('*'):
            rest = e[1:].strip()
            cw = None
            if rest.startswith('('):
                dd = 0; cut = 0
                for ci, ch in enumerate(rest):
                    if ch == '(': dd += 1
                    elif ch == ')':
                        dd -= 1
                        if dd == 0:
                            cut = ci + 1; break
                cw = type_size(rest[1:cut-1])
                rest = rest[cut:].strip()
            rest = strip_casts(rest)
            m = re.match(r'^([A-Za-z_]\w*)$', rest)
            if m: return m.group(1), post, cw
            m2 = re.match(r'^([A-Za-z_]\w*)\s*\+\s*(0x[0-9A-Fa-f]+|\d+)$', rest)
            if m2: return (m2.group(1), int(m2.group(2), 0)), post, cw
        m3 = re.match(r'^([A-Za-z_]\w*)\s*\[\s*(0x[0-9A-Fa-f]+|\d+)\s*\]$', e)
        if m3: return (m3.group(1), int(m3.group(2), 0)), post, None
        return None, False, None

    def elem_scale(var, raw_expr=''):
        m_cast = re.match(r'^\(\s*([A-Za-z_][A-Za-z0-9_: ]*\*)\s*\)\s*' + re.escape(var) + r'\b', raw_expr.strip())
        if m_cast:
            return type_size(m_cast.group(1))
        if var in locs and locs[var]['arr']:
            return type_size(locs[var]['type'])
        pt = ptypes.get(var, '')
        if '*' in pt:
            return type_size(pt)
        return 1

    def walk(nodes, sptrs, conds, loop_ctx, writes):
        sends = []
        for nd in nodes:
            kind = nd[0]
            if kind == 'stmt':
                st = nd[1].strip()
                # check send call first (captures current buffer state!)
                for m in re.finditer(r'\b(sub_C6E600|sub_C6E8E0)\s*\(', st):
                    fn = m.group(1)
                    i = m.end(); d = 1
                    while i < len(st) and d > 0:
                        if st[i] == '(': d += 1
                        elif st[i] == ')': d -= 1
                        i += 1
                    args = split_args(st[m.end():i-1])
                    if len(args) < 3: continue
                    pid = parse_int(args[0])
                    buf_expr = strip_casts(args[2])
                    bebp, _ = ptr_span(buf_expr, locs)
                    if bebp is None and buf_expr in sptrs and isinstance(sptrs[buf_expr], int):
                        bebp = sptrs[buf_expr]
                    if bebp is None:
                        bebp, _ = ptr_span(buf_expr, locs)
                    blen = eval_len_expr(args[1], locs)
                    if blen is None:
                        # cursor diff: A - B
                        e = args[1].strip()
                        mm = re.match(r'^(.+?)\s*-\s*(.+)$', e)
                        if mm:
                            la = strip_casts(mm.group(1))
                            rb = strip_casts(mm.group(2))
                            # handle A + const - B
                            extra = 0
                            ma = re.match(r'^([A-Za-z_]\w*)\s*\+\s*(0x[0-9A-Fa-f]+|\d+)$', la)
                            if ma:
                                la = ma.group(1); extra = int(ma.group(2), 0)
                            va = sptrs.get(la)
                            if va is None:
                                va, _ = ptr_span(la, locs)
                            vb = sptrs.get(rb)
                            if vb is None:
                                vb, _ = ptr_span(rb, locs)
                            if isinstance(va, int) and isinstance(vb, int):
                                blen = va + extra - vb
                            elif va is not None or vb is not None:
                                blen = f"dyn({args[1]})"
                    if blen is None and args[1] in sptrs:
                        pass
                    rel_writes = []
                    if isinstance(bebp, int):
                        for w in writes:
                            if isinstance(w['ebp'], int):
                                off = w['ebp'] - bebp
                                if off >= 0 and (not isinstance(blen, int) or off < blen + 32):
                                    w2 = dict(w); w2['off'] = off
                                    rel_writes.append(w2)
                    sends.append({
                        'fn': FUNCS[idx]['addr'], 'channel': 'observer' if fn == 'sub_C6E8E0' else 'main',
                        'pid': pid, 'pid_raw': args[0], 'len': blen, 'len_raw': args[1],
                        'buf_ebp': bebp, 'buf_raw': args[2], 'cond': list(conds), 'loop': list(loop_ctx),
                        'writes': rel_writes, 'stmt': st[:160]
                    })
                    last_assign[fn] = pid
                    continue

                # cursor post-inc write: *p++ = x
                m_pi = re.match(r'^\*\s*([A-Za-z_]\w*)\+\+\s*=\s*(.+)$', st)
                if m_pi:
                    pn, rhs = m_pi.group(1), m_pi.group(2)
                    if pn in sptrs and isinstance(sptrs[pn], int) and in_window(sptrs[pn]):
                        writes = writes + [{'ebp': sptrs[pn], 'width': 1, 'kind': 'cursor_u8', 'src': rhs, 'cond': list(conds), 'loop': list(loop_ctx)}]
                        sptrs[pn] = sptrs[pn] + 1
                    continue

                # cursor advance: p += N; p = p + N; p = (char*)p + N; p = &vN
                m_inc = re.match(r'^([A-Za-z_]\w*)\s*\+=\s*(.+)$', st)
                if m_inc and m_inc.group(1) in sptrs:
                    pn = m_inc.group(1)
                    rv = parse_int(m_inc.group(2))
                    if rv is not None and isinstance(sptrs[pn], int):
                        esz = elem_scale(pn)
                        sptrs[pn] = sptrs[pn] + rv * esz
                    else:
                        sptrs[pn] = f"{sptrs[pn]}+{m_inc.group(2)}"
                    continue

                # memcpy(dst, src, N) / strcpy / strncpy / memset
                m_mc = re.match(r'^(memcpy|qmemcpy|strcpy|strncpy|memset)\s*\((.*)\)$', st)
                if m_mc:
                    fn = m_mc.group(1)
                    margs = split_args(m_mc.group(2))
                    if len(margs) >= 2:
                        de = strip_casts(margs[0])
                        dep = sptrs.get(de)
                        if dep is None:
                            dep, _ = ptr_span(de, locs)
                        if dep is not None and in_window(dep):
                            if fn in ('memcpy', 'qmemcpy', 'memset') and len(margs) >= 3:
                                w = parse_int(margs[2])
                                if w is None: w = eval_len_expr(margs[2], locs)
                                if w is None: w = f"dyn({margs[2]})"
                            elif fn == 'strncpy' and len(margs) >= 3:
                                wv = parse_int(margs[2])
                                w = f"strz(max {wv})" if wv is not None else f"strz({margs[2]})"
                            else:
                                w = 'strz'
                            src = margs[1].strip() if fn != 'memset' else f"memset({margs[1].strip()})"
                            writes = writes + [{'ebp': dep, 'width': w, 'kind': fn, 'src': src, 'cond': list(conds), 'loop': list(loop_ctx)}]
                            continue

                # assignment
                m_asg = re.match(r'^(.+?)\s*=\s*(.+)$', st)
                if m_asg and '==' not in st:
                    lhs, rhs = m_asg.group(1).strip(), m_asg.group(2).strip()
                    last_assign[lhs] = rhs
                    # pointer assignment to stack local?
                    rhs_c = strip_casts(rhs)
                    # 1) cursor copy / cursor + K / cursor - K (must run BEFORE local_ebp_span)
                    m_cp = re.match(r'^([A-Za-z_]\w*)\s*(?:([+\-])\s*(0x[0-9A-Fa-f]+|\d+))?$', rhs_c)
                    if m_cp and m_cp.group(1) in sptrs and re.match(r'^[A-Za-z_]\w*$', lhs) and not rhs.startswith('*'):
                        src_p = sptrs[m_cp.group(1)]
                        if m_cp.group(2) and isinstance(src_p, int):
                            esz = elem_scale(m_cp.group(1), rhs)
                            delta = int(m_cp.group(3), 0) * esz * (-1 if m_cp.group(2) == '-' else 1)
                            sptrs[lhs] = src_p + delta
                        else:
                            sptrs[lhs] = src_p if not m_cp.group(2) else f"{src_p}{m_cp.group(2)}{m_cp.group(3)}"
                        continue
                    # 2) fresh pointer seed from &local / &arr[K] / bare array name
                    is_seed = rhs_c.startswith('&') or (rhs_c in locs and bool(locs[rhs_c]['arr']))
                    pe, _ = local_ebp_span(rhs_c, locs) if is_seed else (None, None)
                    if pe is not None and in_window(pe) and re.match(r'^[A-Za-z_]\w*$', lhs) and not rhs.startswith('*'):
                        sptrs[lhs] = pe
                        continue
                    # deref write through cursor: *(_DWORD *)p = x
                    if lhs.startswith('*'):
                        tgt, post, cw = parse_deref_target(lhs)
                        if tgt is not None:
                            if isinstance(tgt, tuple):
                                pn, add = tgt
                                base_p = sptrs.get(pn)
                                if isinstance(base_p, int):
                                    dep = base_p + add
                                else:
                                    dep = None
                            else:
                                pn = tgt
                                dep = sptrs.get(pn)
                                if dep is None and pn in locs and '*' not in locs[pn]['type']:
                                    dep = locs[pn]['ebp']
                            if dep is not None and in_window(dep):
                                if cw is None:
                                    cw = elem_scale(pn if isinstance(tgt, str) else tgt[0])
                                writes = writes + [{'ebp': dep, 'width': cw, 'kind': 'deref', 'src': rhs, 'cond': list(conds), 'loop': list(loop_ctx)}]
                                if post and isinstance(dep, int):
                                    sptrs[pn] = dep + cw
                                continue
                    # direct local write: v7 = x; v8[0] = x
                    dep, sz_hint = local_ebp_span(strip_casts(lhs), locs)
                    if dep is not None and in_window(dep):
                        # exclude pointer locals that are params/cursors not part of packet unless in buffer range
                        nm = re.match(r'^([A-Za-z_]\w*)', strip_casts(lhs))
                        if nm and nm.group(1) in locs:
                            inf = locs[nm.group(1)]
                            if '*' in inf['type'] and not inf['arr']:
                                continue  # pointer variable itself, not payload
                            w = inf['arr'] * type_size(inf['type']) if inf['arr'] else type_size(inf['type'])
                            if w > 4 and not inf['arr']: w = 4
                            writes = writes + [{'ebp': dep, 'width': w, 'kind': 'local', 'src': rhs, 'cond': list(conds), 'loop': list(loop_ctx)}]
            elif kind == 'if':
                cond = nd[1].strip()
                s1, p1, w1 = walk(nd[2], dict(sptrs), conds + [cond], loop_ctx, writes)
                sends.extend(s1)
                if nd[3]:
                    s2, p2, w2 = walk(nd[3], dict(sptrs), conds + [f"!({cond})"], loop_ctx, writes)
                    sends.extend(s2)
                    sptrs = p2
                else:
                    sptrs = p1
            elif kind == 'switch':
                end_p = dict(sptrs)
                for cv, cnodes in nd[2]:
                    lbl = f"{nd[1]}=={cv}" if cv is not None else 'default'
                    s1, p1, w1 = walk(cnodes, dict(sptrs), conds + [f"switch({nd[1]}):{lbl}"], loop_ctx, writes)
                    sends.extend(s1)
                    end_p.update(p1)
                sptrs = end_p
            elif kind == 'loop':
                hdr = nd[2]
                m = re.search(r';\s*([A-Za-z_]\w*)\s*<\s*([^;]+);', hdr)
                trip = m.group(2).strip() if m else f"while({hdr})"
                s1, p1, w1 = walk(nd[3], dict(sptrs), conds, loop_ctx + [f"loop<{trip}>"], writes)
                sends.extend(s1)
        return sends, sptrs, writes

    items = tokenize_stmts(clean[clean.find('{')+1:clean.rfind('}')])
    sends, _, _ = walk(items, {}, [], [], [])
    return {'addr': FUNCS[idx]['addr'], 'strings': strings, 'sends': sends}


if __name__ == '__main__':
    for a in ['0072AF20', '0083E120']:
        r = analyze_tcp_reader(ADDR2IDX[a])
        print("===", a, r['buf_param'], "min_len:", r['min_len_needed'])
        for rd in r['reads']:
            print(f"  +{rd['off']:<6} w={str(rd['width']):<6} {rd['kind']:<10} -> {rd['dst'][:40]:<40} loop={rd['loop']} cond={rd['cond'][:1]} uses={rd.get('uses')}")
        print("  strings:", r['strings'][:10])
