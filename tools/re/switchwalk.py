#!/usr/bin/env python3
import re, sys
import os as _os
HERE = _os.path.dirname(_os.path.abspath(__file__))

sys.path.insert(0, HERE)
from cparse import FUNCS, BODIES, ADDR2IDX, parse_int

_RE_WS = re.compile(r'\s+')
_RE_LABEL = re.compile(r'([A-Za-z_]\w*)\s*:\s*(?!:)')
_RE_IF = re.compile(r'if\s*\(')
_RE_ELSE = re.compile(r'else\b')
_RE_SWITCH = re.compile(r'switch\s*\(')
_RE_LOOP = re.compile(r'(for|while)\s*\(')
_RE_DO = re.compile(r'do\b')
_RE_SPC = re.compile(r'\s+')
# Hex-Rays renders compiler-generated pseudo-functions with IDA's paired
# backtick/apostrophe quoting (for example, `eh vector constructor iterator').
# These are identifiers, not C character literals; leaving the apostrophe in
# place makes the statement scanner think the rest of the function is quoted.
_RE_IDA_QUOTED_IDENTIFIER = re.compile(r"`[^']*'")

def _normalize_ida_quoted_identifiers(s):
    return _RE_IDA_QUOTED_IDENTIFIER.sub('__ida_quoted_identifier__', s)

def tokenize_stmts(s):
    """Split a block body into top-level items: if/switch/label/simple-stmt (single pass, O(N))."""
    s = _normalize_ida_quoted_identifiers(s)
    items = []
    i = 0
    n = len(s)
    while i < n:
        m = _RE_WS.match(s, i)
        if m:
            i = m.end()
            continue
        if i >= n: break
        if s.startswith('//', i):
            j = s.find('\n', i)
            i = n if j == -1 else j + 1
            continue
        m = _RE_LABEL.match(s, i)
        if m and m.group(1) not in ('case', 'default'):
            items.append(('label', m.group(1)))
            i = m.end()
            continue
        m = _RE_IF.match(s, i)
        if m:
            p_start = m.end() - 1
            p_end = match_paren(s, p_start)
            cond = s[p_start+1:p_end].strip()
            j = p_end + 1
            while j < n and s[j].isspace(): j += 1
            then_blk, j = read_block_or_stmt(s, j)
            k = j
            while k < n and s[k].isspace(): k += 1
            else_blk = []
            if _RE_ELSE.match(s, k):
                k += 4
                while k < n and s[k].isspace(): k += 1
                else_blk, k = read_block_or_stmt(s, k)
            items.append(('if', cond, then_blk, else_blk))
            i = k
            continue
        m = _RE_SWITCH.match(s, i)
        if m:
            p_start = m.end() - 1
            p_end = match_paren(s, p_start)
            expr = s[p_start+1:p_end].strip()
            j = p_end + 1
            while j < n and s[j].isspace(): j += 1
            assert s[j] == '{', f"switch not followed by brace: {s[j:j+40]}"
            b_end = match_brace(s, j)
            cases = parse_cases(s[j+1:b_end])
            items.append(('switch', expr, cases))
            i = b_end + 1
            continue
        if s[i] == '{':
            b_end = match_brace(s, i)
            items.extend(tokenize_stmts(s[i+1:b_end]))
            i = b_end + 1
            continue
        m = _RE_LOOP.match(s, i)
        if m:
            p_start = m.end() - 1
            p_end = match_paren(s, p_start)
            hdr = s[p_start+1:p_end].strip()
            j = p_end + 1
            while j < n and s[j].isspace(): j += 1
            body_nodes, j = read_block_or_stmt(s, j)
            items.append(('loop', m.group(1), hdr, body_nodes))
            i = j
            continue
        if _RE_DO.match(s, i):
            i += 2
            while i < n and s[i].isspace(): i += 1
            body_nodes, j = read_block_or_stmt(s, i)
            k = j
            while k < n and s[k].isspace(): k += 1
            m = _RE_LOOP.match(s, k)
            if m and m.group(1) == 'while':
                pe = match_paren(s, m.end() - 1)
                k = pe + 1
                if k < n and s[k] == ';': k += 1
            items.append(('loop', 'do', '', body_nodes))
            i = k
            continue
        j = i
        depth = 0
        in_str = False
        in_chr = False
        while j < n:
            ch = s[j]
            if ch in '"\'':
                bs = 0; k = j - 1
                while k >= 0 and s[k] == '\\': bs += 1; k -= 1
                if bs % 2 == 0:
                    if ch == '"' and not in_chr: in_str = not in_str
                    elif ch == "\'" and not in_str: in_chr = not in_chr
            if not in_str and not in_chr:
                if ch in '([{': depth += 1
                elif ch in ')]}':
                    if ch == '}' and depth == 0:
                        break
                    depth -= 1
                elif ch == ';' and depth == 0:
                    break
            j += 1
        stmt = s[i:j].strip()
        if stmt:
            items.append(('stmt', _RE_SPC.sub(' ', stmt)))
        i = max(j + 1, i + 1) if (j < n and s[j] == ';') else max(j, i + 1)
    return items

def match_paren(s, start):
    d = 0; in_str = False
    for i in range(start, len(s)):
        ch = s[i]
        if ch == '"':
            bs = 0; k = i - 1
            while k >= 0 and s[k] == '\\': bs += 1; k -= 1
            if bs % 2 == 0: in_str = not in_str
        if not in_str:
            if ch == '(': d += 1
            elif ch == ')':
                d -= 1
                if d == 0: return i
    raise ValueError("unbalanced paren")

def match_brace(s, start):
    d = 0; in_str = False
    for i in range(start, len(s)):
        ch = s[i]
        if ch == '"':
            bs = 0; k = i - 1
            while k >= 0 and s[k] == '\\': bs += 1; k -= 1
            if bs % 2 == 0: in_str = not in_str
        if not in_str:
            if ch == '/' and i+1 < len(s) and s[i+1] == '/':
                j = s.find('\n', i)
                if j == -1: return len(s)-1
                # skip comment by replacing? simpler: pre-strip comments
            if ch == '{': d += 1
            elif ch == '}':
                d -= 1
                if d == 0: return i
    raise ValueError("unbalanced brace")

def strip_comments(s):
    # strip // comments while preserving strings
    out = []
    i = 0; n = len(s); in_str = False
    while i < n:
        ch = s[i]
        if ch == '"':
            bs = 0; k = i - 1
            while k >= 0 and s[k] == '\\': bs += 1; k -= 1
            if bs % 2 == 0: in_str = not in_str
        if not in_str and ch == '/' and i+1 < n and s[i+1] == '/':
            j = s.find('\n', i)
            i = n if j == -1 else j
            continue
        out.append(ch)
        i += 1
    return ''.join(out)

def read_block_or_stmt(s, i):
    if i >= len(s):
        return [], i
    if s[i] == '{':
        e = match_brace(s, i)
        return tokenize_stmts(s[i+1:e]), e + 1
    return tokenize_stmts_one(s, i)

def tokenize_stmts_one(s, start=0):
    s = _normalize_ida_quoted_identifiers(s)
    n = len(s)
    i = start
    while i < n and s[i].isspace(): i += 1
    if i >= n: return [], i
    m = _RE_IF.match(s, i)
    if m:
        p_start = m.end() - 1
        pe = match_paren(s, p_start)
        cond = s[p_start+1:pe].strip()
        j = pe + 1
        while j < n and s[j].isspace(): j += 1
        then_blk, j = read_block_or_stmt(s, j)
        k = j
        while k < n and s[k].isspace(): k += 1
        else_blk = []
        if _RE_ELSE.match(s, k):
            k += 4
            while k < n and s[k].isspace(): k += 1
            else_blk, k = read_block_or_stmt(s, k)
        return [('if', cond, then_blk, else_blk)], k
    m = _RE_LOOP.match(s, i)
    if m:
        pe = match_paren(s, m.end() - 1)
        hdr = s[pe - (pe - (m.end() - 1)) + 1:pe].strip()
        hdr = s[m.end():pe].strip()
        j = pe + 1
        while j < n and s[j].isspace(): j += 1
        body_nodes, j = read_block_or_stmt(s, j)
        return [('loop', m.group(1), hdr, body_nodes)], j
    m = _RE_SWITCH.match(s, i)
    if m:
        pe = match_paren(s, m.end() - 1)
        expr = s[m.end():pe].strip()
        j = pe + 1
        while j < n and s[j].isspace(): j += 1
        if s[j] == '{':
            b_end = match_brace(s, j)
            return [('switch', expr, parse_cases(s[j+1:b_end]))], b_end + 1
    if s[i] == '{':
        e = match_brace(s, i)
        return tokenize_stmts(s[i+1:e]), e + 1
    d = 0; in_str = False; in_chr = False
    j = i
    while j < n:
        ch = s[j]
        if ch in '"\'':
            bs = 0; k = j - 1
            while k >= 0 and s[k] == '\\': bs += 1; k -= 1
            if bs % 2 == 0:
                if ch == '"' and not in_chr: in_str = not in_str
                elif ch == "\'" and not in_str: in_chr = not in_chr
        if not in_str and not in_chr:
            if ch in '([{': d += 1
            elif ch in ')]}':
                if ch == '}' and d == 0: break
                d -= 1
            elif ch == ';' and d == 0:
                stmt = s[i:j].strip()
                return ([('stmt', _RE_SPC.sub(' ', stmt))] if stmt else []), j + 1
        j += 1
    stmt = s[i:j].strip()
    return ([('stmt', _RE_SPC.sub(' ', stmt))] if stmt else []), j

def parse_cases(body):
    items = tokenize_stmts_cases(body)
    return items

def tokenize_stmts_cases(s):
    headers = []
    i = 0
    n = len(s)
    while i < n:
        while i < n and s[i].isspace():
            i += 1
        if i >= n:
            break
        m = re.match(r'case\s+(-?0x[0-9A-Fa-f]+|-?\d+)\s*[uUlL]*\s*:', s[i:])
        if m:
            headers.append((i, parse_int(m.group(1)), m.end()))
            i += m.end()
            continue
        m = re.match(r'default\s*:', s[i:])
        if m:
            headers.append((i, None, m.end()))
            i += m.end()
            continue
        start_i = i
        if s[i] == '{':
            i = match_brace(s, i) + 1
            continue
        m2 = re.match(r'(if|switch|for|while)\s*\(', s[i:])
        if m2:
            pe = match_paren(s, i + m2.end() - 1)
            j = pe + 1
            while j < n and s[j].isspace(): j += 1
            _, j = read_block_or_stmt(s, j)
            if m2.group(1) == 'if':
                k = j
                while k < n and s[k].isspace(): k += 1
                if re.match(r'else\b', s[k:]):
                    k += 4
                    while k < n and s[k].isspace(): k += 1
                    _, k = read_block_or_stmt(s, k)
                j = k
            i = max(j, pe + 1)
            continue
        if re.match(r'do\b', s[i:]):
            j = i + 2
            while j < n and s[j].isspace(): j += 1
            _, j = read_block_or_stmt(s, j)
            while j < n and s[j].isspace(): j += 1
            mw = re.match(r'while\s*\(', s[j:])
            if mw:
                j = match_paren(s, j + mw.end() - 1) + 1
                if j < n and s[j] == ';': j += 1
            i = max(j, i + 2)
            continue
        # simple statement or label
        d = 0
        in_str = False
        while i < n:
            ch = s[i]
            if ch == '"':
                bs = 0; k = i - 1
                while k >= 0 and s[k] == '\\': bs += 1; k -= 1
                if bs % 2 == 0: in_str = not in_str
            if not in_str:
                if ch in '([{': d += 1
                elif ch in ')]}':
                    if ch == '}' and d == 0:
                        break
                    d -= 1
                elif ch == ';' and d == 0:
                    i += 1
                    break
                elif ch == ':' and d == 0:
                    i += 1
                    break
            i += 1
        if i <= start_i:
            i = start_i + 1

    if not headers:
        return [(None, tokenize_stmts(s))]

    raw_cases = []
    for idx, (pos, val, hlen) in enumerate(headers):
        cstart = pos + hlen
        cend = headers[idx+1][0] if idx + 1 < len(headers) else n
        nodes = tokenize_stmts(s[cstart:cend])
        raw_cases.append([val, nodes])

    merged = []
    fallthrough_values = []
    fallthrough_default = False

    def expand_values(value):
        if value is None:
            return None
        return value if isinstance(value, list) else [value]

    def append_case(values, nodes):
        if values is None:
            if merged and merged[-1][1] == nodes and merged[-1][0] is None and nodes:
                return
            merged.append([None, nodes])
            return
        value = values[0] if len(values) == 1 else values
        if merged and merged[-1][1] == nodes and merged[-1][0] is not None and nodes:
            merged[-1][0] = expand_values(merged[-1][0]) + values
        else:
            merged.append([value, nodes])

    for val, nodes in raw_cases:
        values = expand_values(val)
        if not nodes:
            if values is None:
                fallthrough_default = True
            else:
                fallthrough_values.extend(values)
            continue

        # Consecutive empty case labels all fall through to the next action.
        # Preserve every label, not only the last one, so switchwalk can resolve
        # grouped cases such as the long sub_5EB290 forwarder block.
        if values is None:
            if fallthrough_values:
                append_case(fallthrough_values, nodes)
            append_case(None, nodes)
        else:
            append_case(fallthrough_values + values, nodes)
            if fallthrough_default:
                append_case(None, nodes)
        fallthrough_values = []
        fallthrough_default = False

    if fallthrough_values:
        append_case(fallthrough_values, [])
    if fallthrough_default:
        append_case(None, [])
    return [(v, nd) for v, nd in merged]

# ---------- Symbolic constraint walker ----------
class Domain:
    """Set of allowed packet IDs: represented as sorted disjoint intervals + excluded singletons (simplified)."""
    def __init__(self, lo=0, hi=65535):
        self.intervals = [(lo, hi)] if lo <= hi else []
        self.excl = set()
    def clone(self):
        d = Domain(1, 0)
        d.intervals = list(self.intervals)
        d.excl = set(self.excl)
        return d
    def intersect_range(self, lo, hi):
        new = []
        for a, b in self.intervals:
            x, y = max(a, lo), min(b, hi)
            if x <= y: new.append((x, y))
        self.intervals = new
        return self
    def only(self, k):
        if k in self.excl or not any(a <= k <= b for a, b in self.intervals):
            self.intervals = []
        else:
            self.intervals = [(k, k)]
        return self
    def exclude(self, k):
        self.excl.add(k)
        new = []
        for a, b in self.intervals:
            if a <= k <= b:
                if a <= k-1: new.append((a, k-1))
                if k+1 <= b: new.append((k+1, b))
            else: new.append((a, b))
        self.intervals = new
        return self
    def values_if_small(self, limit=80):
        total = sum(b - a + 1 for a, b in self.intervals)
        if total > limit: return None
        return [x for a, b in self.intervals for x in range(a, b+1) if x not in self.excl]
    def is_empty(self):
        return not self.intervals
    def __repr__(self):
        return f"Dom({self.intervals}, -{sorted(self.excl)[:6]})"

def strip_casts_var(expr):
    e = expr.strip()
    while e.startswith('('):
        # cast like (unsigned __int16)v31 or (__int16)v8
        m = re.match(r'^\(\s*(?:unsigned|signed)?\s*(?:__int16|__int8|int|char|short|long)\s*\)\s*(.+)$', e)
        if m: e = m.group(1).strip()
        elif e.startswith('(') and e.endswith(')'): e = e[1:-1].strip()
        else: break
    return e

def cond_domains(cond, pkt_vars, offsets, dom):
    """Return (true_dom, false_dom, handled) for condition on packet var."""
    c = cond.strip()
    # strip outer parens
    while c.startswith('(') and c.endswith(')'):
        try:
            if match_paren(c, 0) == len(c)-1: c = c[1:-1].strip()
            else: break
        except ValueError: break
    # find top-level || or &&
    for op in ('||', '&&'):
        d = 0
        for i in range(len(c)-1):
            ch = c[i]
            if ch == '(': d += 1
            elif ch == ')': d -= 1
            elif d == 0 and c[i:i+2] == op:
                lt, lf, h1 = cond_domains(c[:i], pkt_vars, offsets, dom)
                rt, rf, h2 = cond_domains(c[i+2:], pkt_vars, offsets, dom)
                if h1 and h2:
                    if op == '||':
                        t = union_dom(lt, rt)
                        f = intersect_dom(lf, rf)
                    else:
                        t = intersect_dom(lt, rt)
                        f = union_dom(lf, rf)
                    return t, f, True
                if h1 or h2:
                    # one side is an opaque runtime flag (not on packet var):
                    # true branch narrows to the packet-conditioned side; false branch keeps full domain
                    pt = lt if h1 else rt
                    if op == '&&':
                        return pt, dom.clone(), True
                    else:
                        return dom.clone(), (lf if h1 else rf), True
    # unary !
    if c.startswith('!'):
        t, f, h = cond_domains(c[1:], pkt_vars, offsets, dom)
        if h: return f, t, True
    m = re.match(r'^(.+?)\s*(==|!=|>=|<=|>|<)\s*(0x[0-9A-Fa-f]+|\d+)\s*[uUlL]*$', c)
    if m:
        var = strip_casts_var(m.group(1))
        op = m.group(2)
        k = int(m.group(3), 0)
        if var in pkt_vars:
            off = offsets.get(var, 0)
            pkt_k = (k - off) & 0xFFFFFFFF
            t = dom.clone(); f = dom.clone()
            if op == '==': t.only(pkt_k); f.exclude(pkt_k)
            elif op == '!=': t.exclude(pkt_k); f.only(pkt_k)
            elif op == '>': t.intersect_range(pkt_k+1, 65535); f.intersect_range(0, pkt_k)
            elif op == '>=': t.intersect_range(pkt_k, 65535); f.intersect_range(0, pkt_k-1)
            elif op == '<': t.intersect_range(0, pkt_k-1); f.intersect_range(pkt_k, 65535)
            elif op == '<=': t.intersect_range(0, pkt_k); f.intersect_range(pkt_k+1, 65535)
            return t, f, True
    return dom.clone(), dom.clone(), False

def union_dom(a, b):
    d = a.clone()
    d.intervals = sorted(d.intervals + b.intervals)
    # merge
    mg = []
    for x, y in d.intervals:
        if mg and x <= mg[-1][1] + 1: mg[-1] = (mg[-1][0], max(mg[-1][1], y))
        else: mg.append((x, y))
    d.intervals = mg
    d.excl = a.excl & b.excl
    return d

def intersect_dom(a, b):
    d = Domain(1, 0)
    for x1, y1 in a.intervals:
        for x2, y2 in b.intervals:
            lo, hi = max(x1, x2), min(y1, y2)
            if lo <= hi: d.intervals.append((lo, hi))
    d.excl = a.excl | b.excl
    for k in d.excl: d.exclude(k)
    return d

def extract_dispatcher(body):
    clean = strip_comments(body)
    b_start = clean.find('{')
    b_end = clean.rfind('}')
    items = tokenize_stmts(clean[b_start+1:b_end])
    results = {}   # pkt_id -> list of action dicts
    pending_labels = {}  # label -> (domain, offsets)

    def record(dom, action):
        vals = dom.values_if_small(100)
        if vals is None:
            results.setdefault('RANGE:' + repr(dom), []).append(action)
            return
        if not vals:
            return
        for v in vals:
            results.setdefault(v, []).append(action)

    pre_actions = []
    def walk(nodes, dom, offs, in_dispatch=False):
        if dom.is_empty(): return
        i = 0
        while i < len(nodes):
            nd = nodes[i]
            kind = nd[0]
            if kind == 'label':
                lbl = nd[1]
                if lbl in pending_labels:
                    jdom, joffs = pending_labels.pop(lbl)
                    dom = union_dom(dom, jdom)
                    offs = {**offs, **joffs}
                i += 1
                continue
            if kind == 'stmt':
                st = nd[1]
                for mm in re.finditer(r'sub_C6E(?:6A0|920|8E0)\s*\(\s*&([A-Za-z_]\w*)', st):
                    offs[mm.group(1)] = 0
                # alias: vX = (unsigned __int16)root;
                m = re.match(r'^([A-Za-z_]\w*)\s*=\s*(.+)$', st)
                if m:
                    lhs, rhs = m.group(1), strip_casts_var(m.group(2))
                    if rhs in offs:
                        offs[lhs] = offs[rhs]
                    elif re.match(r'^sub_C6EFF0\s*\(', rhs):
                        offs[lhs] = 0
                    else:
                        m2 = re.match(r'^([A-Za-z_]\w*)\s*-\s*(0x[0-9A-Fa-f]+|\d+)[uUlL]*$', rhs)
                        if m2 and m2.group(1) in offs:
                            offs[lhs] = offs[m2.group(1)] - int(m2.group(2), 0)
                        else:
                            offs.pop(lhs, None)
                m = re.match(r'^([A-Za-z_]\w*)\s*(-=|\+=)\s*(0x[0-9A-Fa-f]+|\d+)[uUlL]*$', st)
                if m and m.group(1) in offs:
                    delta = int(m.group(3), 0)
                    offs[m.group(1)] += (-delta if m.group(2) == '-=' else delta)
                if st == 'return':
                    return
                # check calls in stmt
                calls = extract_actions(st)
                if calls:
                    if in_dispatch:
                        record(dom, {'calls': calls, 'stmt': st})
                    else:
                        pre_actions.append(st)
                i += 1
                continue
            if kind == 'if':
                _, cond, then_n, else_n = nd
                td, fd, handled = cond_domains(cond, offs, offs, dom)
                # check if then branch is pure goto / short action
                walk(then_n, td, dict(offs), in_dispatch or handled)
                # if then branch ends with goto, capture it
                for g in find_gotos(then_n):
                    if g in pending_labels:
                        pending_labels[g] = (union_dom(pending_labels[g][0], td), {**pending_labels[g][1], **offs})
                    else:
                        pending_labels[g] = (td.clone(), dict(offs))
                # if then branch terminates (return/break/continue/goto at end), else gets fd; else dom = union(td_if_fallthrough, fd)
                if terminates(then_n):
                    dom = fd
                else:
                    dom = union_dom(td, fd) if not handled else fd  # conservative: after non-terminating if, constraints mostly unchanged
                walk(else_n, fd, dict(offs), in_dispatch)
                i += 1
                continue
            if kind == 'loop':
                # process loop body once (conservative: clear offsets modified inside)
                walk(nd[3], dom.clone(), dict(offs), in_dispatch)
                i += 1
                continue
            if kind == 'switch':
                _, expr, cases = nd
                var = strip_casts_var(expr)
                off = offs.get(var, 0) if var in offs else None
                if off is None:
                    for vals, cnodes in cases:
                        walk(cnodes, dom.clone(), dict(offs), in_dispatch)
                        for g in find_gotos(cnodes):
                            if g in pending_labels:
                                pending_labels[g] = (union_dom(pending_labels[g][0], dom), {**pending_labels[g][1], **offs})
                            else:
                                pending_labels[g] = (dom.clone(), dict(offs))
                    has_def = any(vals is None for vals, _ in cases)
                    all_term = all(terminates(cnodes) for _, cnodes in cases)
                    if has_def and all_term:
                        return
                    i += 1
                    continue
                else:
                    covered = Domain(1, 0)
                    has_def = False
                    fall_dom = Domain(1, 0)
                    for vals, cnodes in cases:
                        if vals is None:
                            has_def = True
                            continue
                        vlist = vals if isinstance(vals, list) else [vals]
                        cd = dom.clone()
                        cd.intersect_range(0, -1)
                        for cv in vlist:
                            one = dom.clone().only(cv - off)
                            cd = union_dom(cd, one)
                            covered = union_dom(covered, one)
                        walk(cnodes, cd, dict(offs), True)
                        for g in find_gotos(cnodes):
                            if g in pending_labels:
                                pending_labels[g] = (union_dom(pending_labels[g][0], cd), {**pending_labels[g][1], **offs})
                            else:
                                pending_labels[g] = (cd.clone(), dict(offs))
                        if not terminates(cnodes):
                            fall_dom = union_dom(fall_dom, cd)
                    rem = intersect_dom(dom, complement_dom(covered))
                    for vals, cnodes in cases:
                        if vals is None:
                            walk(cnodes, rem, dict(offs), True)
                            for g in find_gotos(cnodes):
                                if g in pending_labels:
                                    pending_labels[g] = (union_dom(pending_labels[g][0], rem), {**pending_labels[g][1], **offs})
                                else:
                                    pending_labels[g] = (rem.clone(), dict(offs))
                            if not terminates(cnodes):
                                fall_dom = union_dom(fall_dom, rem)
                    post = fall_dom if has_def else union_dom(rem, fall_dom)
                    if post.is_empty():
                        return
                    dom = post
                    i += 1
                    continue
            i += 1

    offs = {}
    sig = body[:body.find('{')]
    from cparse import split_args
    pm = re.search(r'\(([^()]*)\)\s*$', sig.strip())
    if pm:
        params = split_args(pm.group(1))
        if len(params) >= 2:
            p2 = params[1].strip().split()[-1].lstrip('*')
            offs[p2] = 0
    if not offs:
        offs['a2'] = 0
    for mm in re.finditer(r'sub_C6E(?:6A0|920)\s*\(\s*&([A-Za-z_]\w*)', body):
        offs[mm.group(1)] = 0
    for mm in re.finditer(r'([A-Za-z_]\w*)\s*=\s*\(?(?:unsigned __int16|__int16)?\)?\s*sub_C6EFF0\s*\(', body):
        offs[mm.group(1)] = 0
    walk(items, Domain(0, 65535), offs)
    return results, pre_actions

def complement_dom(d):
    res = Domain(0, 65535)
    for a, b in d.intervals:
        res.intersect_range(0, a-1) if False else None
    # easier: start full and subtract
    cur = Domain(0, 65535)
    new_int = []
    pos = 0
    for a, b in sorted(d.intervals):
        if pos <= a-1: new_int.append((pos, a-1))
        pos = max(pos, b+1)
    if pos <= 65535: new_int.append((pos, 65535))
    cur.intervals = new_int
    cur.excl = set()
    return cur

def terminates(nodes):
    if not nodes: return False
    last = nodes[-1]
    if last[0] == 'stmt':
        return last[1].startswith('return') or last[1].startswith('goto ') or last[1] in ('break', 'continue')
    if last[0] == 'if':
        return bool(last[3]) and terminates(last[2]) and terminates(last[3])
    if last[0] == 'loop':
        return False
    if last[0] == 'switch':
        return all(c[0] is not None and terminates(c[1]) for c in last[2]) and any(c[0] is None for c in last[2])
    return False

def find_gotos(nodes):
    out = []
    for nd in nodes:
        if nd[0] == 'stmt' and nd[1].startswith('goto '):
            out.append(nd[1].split()[1].rstrip(';'))
        elif nd[0] == 'if':
            out.extend(find_gotos(nd[2])); out.extend(find_gotos(nd[3]))
    return out

_PAYLOAD_RE = re.compile(r'\b(a1|a2|a3|a4|Src|v5|v8|v10|v14|v15|v28|v29|v31)\b')
_FORWARDERS = {'SUB_5EB290', 'SUB_5ECE70'}
def _call_args_str(st, open_paren_idx):
    d = 0
    for i in range(open_paren_idx, len(st)):
        if st[i] == '(': d += 1
        elif st[i] == ')':
            d -= 1
            if d == 0:
                return st[open_paren_idx+1:i]
    return st[open_paren_idx+1:]

def extract_actions(st):
    calls = []
    if re.search(r'\bsub_C6F[0-9A-F]{3}\s*\(', st) and not re.search(r'\bsub_(?!C6F)[0-9A-Fa-f]{6,8}\s*\(', st) and 'vtable' not in st and '+ 172)' not in st and '+ 252)' not in st:
        return []
    for m in re.finditer(r'\b(sub_[0-9A-Fa-f]{6,8})\s*\(', st):
        nm = m.group(1).upper()
        if nm not in ('SUB_C6EFF0', 'SUB_C6F3B0', 'SUB_C6F020', 'SUB_C6F050',
                      'SUB_C6E5E0', 'SUB_C6E6A0', 'SUB_C6E920', 'SUB_C6E8C0', 'SUB_57B2B0',
                      'SUB_68E9F0', 'SUB_808D30'):
            arg_s = _call_args_str(st, m.end() - 1)
            if nm in _FORWARDERS:
                calls.append('FWD_' + nm[4:])
            else:
                calls.append(nm)
    # virtual calls: capture ONLY invocation paren `)(args)`, not vtable lookup paren
    for m in re.finditer(r'\(\*this\)\s*\[\s*(\d+)\s*\]\s*\)\s*\(', st):
        arg_s = _call_args_str(st, m.end() - 1)
        if _PAYLOAD_RE.search(arg_s):
            calls.append(f'vtable[{m.group(1)}]')
    for m in re.finditer(r'\(\*\s*(?:\(\s*_DWORD\s*\*\s*\)\s*)?(?:this|v\d+|a1)\s*\+\s*(\d+)\s*\)\s*\)\s*\(', st):
        slot = int(m.group(1)) // 4
        arg_s = _call_args_str(st, m.end() - 1)
        if _PAYLOAD_RE.search(arg_s) and slot not in (7, 9, 10, 11, 23):
            calls.append(f'vtable[{slot}]')
    return calls

def FUNCS_SIG(body):
    return body[:body.find('{')]

if __name__ == '__main__':
    for addr in sys.argv[1:]:
        idx = ADDR2IDX[addr.upper().zfill(8)]
        res, pre = extract_dispatcher(BODIES[idx])
        fn = FUNCS[idx]
        print(f"=== {fn['addr']} {fn['sig'][:90]} ===")
        keys = sorted([k for k in res if isinstance(k, int)]) + [k for k in res if not isinstance(k, int)]
        print(f"Resolved {sum(isinstance(k,int) for k in keys)} exact IDs, {sum(not isinstance(k,int) for k in keys)} ranges")
        for k in keys:
            acts = []
            for a in res[k]:
                c = ','.join(a['calls']) if a['calls'] else a['stmt'][:60]
                if c not in acts: acts.append(c)
            print(f"  {k:>6} (0x{k:04X}): {' | '.join(acts)}" if isinstance(k, int) else f"  {k}: {acts}")
