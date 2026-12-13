#!/usr/bin/env python3
import re, json

import os as _os
HERE = _os.path.dirname(_os.path.abspath(__file__))

C_FILE = _os.path.join(_os.path.dirname(_os.path.dirname(HERE)), 'FreeStyleU_DEVM.exe.c')
with open(_os.path.join(HERE, 'index.json')) as f:
    FUNCS = json.load(f)['funcs']
ADDR2IDX = {fn['addr']: i for i, fn in enumerate(FUNCS)}

with open(C_FILE, encoding='utf-8', errors='replace') as f:
    ALL_LINES = f.readlines()

BODIES = []
for fn in FUNCS:
    BODIES.append(''.join(ALL_LINES[fn['line']-1:fn['end_line']]))

def parse_int(s):
    s = s.strip().rstrip('uUlL')
    if s.startswith('0x') or s.startswith('0X'):
        return int(s, 16)
    if re.match(r'^-?\d+$', s):
        return int(s, 10)
    return None

def parse_locals(body):
    locs = {}
    for m in re.finditer(r'^\s+([A-Za-z_][A-Za-z0-9_: ]*?\s*\**\s*)([A-Za-z_]\w*)\s*(?:\[(\d+)\])?\s*;\s*//\s*\[esp\+([0-9A-Fa-f]+)h\]\s*\[ebp([+-][0-9A-Fa-f]+)h\]', body, re.M):
        typ, name, arr, esp, ebp = m.groups()
        ebp_off = int(ebp, 16) if ebp.startswith('+') else -int(ebp[1:], 16)
        locs[name] = {'type': typ.strip(), 'arr': int(arr) if arr else None, 'ebp': ebp_off, 'esp': int(esp, 16)}
    return locs

def split_args(s):
    args = []
    depth = 0
    cur = []
    in_str = False
    in_chr = False
    esc = False
    for ch in s:
        if esc:
            cur.append(ch); esc = False; continue
        if ch == '\\' and (in_str or in_chr):
            cur.append(ch); esc = True; continue
        if ch == '"' and not in_chr:
            in_str = not in_str
        elif ch == "'" and not in_str:
            in_chr = not in_chr
        if not in_str and not in_chr:
            if ch in '([{': depth += 1
            elif ch in ')]}': depth -= 1
            elif ch == ',' and depth == 0:
                args.append(''.join(cur).strip())
                cur = []
                continue
        cur.append(ch)
    if cur:
        args.append(''.join(cur).strip())
    return args

def find_calls(body, names):
    """Yield (start_pos, name, args_list, stmt_start) for calls to given function names."""
    pat = re.compile(r'\b(' + '|'.join(re.escape(n) for n in names) + r')\s*\(')
    for m in pat.finditer(body):
        # skip function definitions/comments at top
        line_start = body.rfind('\n', 0, m.start()) + 1
        prefix = body[line_start:m.start()]
        if prefix.strip().startswith('//'):
            continue
        if m.start() < body.find('{') + 1 and m.start() < 400 and ('//' in body[:body.find('{')]):
            # could be signature line
            before_brace = body[:body.find('{')]
            if m.start() < len(before_brace):
                continue
        i = m.end()
        depth = 1
        in_str = False
        esc = False
        while i < len(body) and depth > 0:
            ch = body[i]
            if esc: esc = False
            elif ch == '\\' and in_str: esc = True
            elif ch == '"': in_str = not in_str
            elif not in_str:
                if ch == '(': depth += 1
                elif ch == ')': depth -= 1
            i += 1
        arg_str = body[m.end():i-1]
        yield m.start(), m.group(1), split_args(arg_str), line_start

def eval_stack_expr(expr, locs, ptr_only=False):
    """Try to evaluate an expression as (base_var, constant_offset_from_ebp). Returns ebp offset int or None."""
    e = expr.strip()
    # strip outer parens and casts
    while True:
        e2 = re.sub(r'^\((?:char|_BYTE|unsigned __int8|int|_DWORD|void|unsigned int|const char)\s*\*+\)\s*', '', e).strip()
        if e2.startswith('(') and e2.endswith(')'):
            # check balanced
            d = 0; ok = True
            for idx, ch in enumerate(e2):
                if ch == '(': d += 1
                elif ch == ')':
                    d -= 1
                    if d == 0 and idx < len(e2)-1: ok = False; break
            if ok: e2 = e2[1:-1].strip()
        if e2 == e: break
        e = e2
    has_amp = e.startswith('&')
    m = re.match(r'^&?([A-Za-z_]\w*)\s*$', e)
    if m and m.group(1) in locs and (not ptr_only or has_amp or locs[m.group(1)]['arr']):
        return locs[m.group(1)]['ebp']
    m = re.match(r'^&?([A-Za-z_]\w*)\s*\[\s*(0x[0-9A-Fa-f]+|\d+)\s*\]$', e)
    if m and m.group(1) in locs and (not ptr_only or has_amp or locs[m.group(1)]['arr']):
        t = locs[m.group(1)]['type']
        esz = (1 if ('char' in t or '_BYTE' in t or '__int8' in t or 'bool' in t) else (2 if ('__int16' in t or 'short' in t or '_WORD' in t) else 4)) if locs[m.group(1)]['arr'] else 1
        return locs[m.group(1)]['ebp'] + int(m.group(2), 0) * esz
    m = re.match(r'^&?([A-Za-z_]\w*)\s*\+\s*(0x[0-9A-Fa-f]+|\d+)$', e)
    if m and m.group(1) in locs and (not ptr_only or has_amp or locs[m.group(1)]['arr']):
        return locs[m.group(1)]['ebp'] + int(m.group(2), 0)
    return None

def eval_len_expr(expr, locs):
    e = expr.strip()
    v = parse_int(e)
    if v is not None:
        return v
    m = re.match(r'^sizeof\s*\(\s*([A-Za-z_]\w*)\s*\)$', e)
    if m and m.group(1) in locs:
        if locs[m.group(1)]['arr']:
            t = locs[m.group(1)]['type']
            esz = 1 if ('char' in t or '_BYTE' in t or '__int8' in t or 'bool' in t) else (2 if ('__int16' in t or 'short' in t or '_WORD' in t) else 4)
            return locs[m.group(1)]['arr'] * esz
        t = locs[m.group(1)]['type']
        if 'char' in t or '_BYTE' in t or '__int8' in t or 'bool' in t: return 1
        if '__int16' in t or 'short' in t or '_WORD' in t: return 2
        return 4
    # pointer difference A - B: split at top-level '-'
    depth = 0
    for i in range(len(e)-1, -1, -1):
        ch = e[i]
        if ch == ')': depth += 1
        elif ch == '(': depth -= 1
        elif ch == '-' and depth == 0:
            # avoid negative literals / '->'
            if i > 0 and e[i-1] == '>':
                continue
            j = i - 1
            while j >= 0 and e[j] == ' ':
                j -= 1
            if j < 0 or e[j] in '(,+-*/':
                continue
            left = e[:i].strip()
            right = e[i+1:].strip()
            la = eval_stack_expr(left, locs, ptr_only=True)
            rb = eval_stack_expr(right, locs, ptr_only=True)
            if la is not None and rb is not None:
                return la - rb
            # A - const
            rv = parse_int(right)
            if la is not None and rv is not None:
                # Pointer-minus-integer needs the pointee scale; do not guess bytes vs elements.
                # Leave this candidate unknown and continue looking for another top-level split.
                continue
    return None
