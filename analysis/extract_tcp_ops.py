#!/usr/bin/env python3
"""
extract_tcp_ops.py -- catalog of the TCP cipher-frame stack send calls.

In the TCP cipher-frame stack (FORMAT.md section 2A) the payload is hand
packed into a local buffer and sent with

    sub_C6E600(opcode, size, buf)
      -> sub_C72AF0(this, opcode, size, buf, NULL)      (build 8B-hdr frame)
      -> sub_C78BA0(this+32860, frame, size+8)          (encrypt whole frame)
      -> sub_C79280(socket, ...)                        (WSASend)

The payload size is usually written as a difference of two stack addresses,
e.g. `(char *)&v8 - (char *)&v7`, and the Hex-Rays locals declare their
`[esp+...]` offsets.  This script reconstructs each constant-opcode call's
payload size from those offsets.

Outputs:
  analysis/tcp_opcodes.json         : literal-opcode sub_C6E600 call sites
  analysis/tcp_dynamic_opcodes.json : call sites whose opcode is a runtime value
  analysis/tcp_wrapper_sends.json   : literal-opcode callers of fixed-size wrappers
  analysis/tcp_opcodes.txt          : literal opcode -> sizes + source call sites

A null `size` remains unresolved when the endpoint depends on a runtime cursor.
"""
import re, json, collections

SRC = "FreeStyleU_DEVM.exe.c"
fn_marker = re.compile(r'^//----- \(([0-9A-Fa-f]+)\)')
# local declaration with an [esp+XXh] offset
decl_re = re.compile(r'\b(\w+)(?:\s*\[\s*(\d+)\s*\])?\s*;\s*//\s*\[esp\+([0-9A-Fa-f]+)h\]')
call_re = re.compile(r'\bsub_C6E600\s*\(')
LITERAL_RE = re.compile(r'(?:0x[0-9A-Fa-f]+|\d+)[uUlL]*\Z')
WRAPPER_RE = re.compile(r'\b(sub_647D60|sub_836BF0)\s*\(')


def split_call_args(line, open_paren):
    """Split one-line C call arguments; also return the closing-paren index."""
    args, cur, depth = [], [], 0
    for pos in range(open_paren, len(line)):
        ch = line[pos]
        if ch == '(':
            depth += 1
            if depth > 1:
                cur.append(ch)
        elif ch == ')':
            depth -= 1
            if depth == 0:
                args.append(''.join(cur).strip())
                return args, pos
            cur.append(ch)
        elif ch == ',' and depth == 1:
            args.append(''.join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    return [], None

lines = open(SRC, encoding='latin1').read().split('\n')
N = len(lines)
markers = [i for i, l in enumerate(lines) if fn_marker.match(l)]
spans = []
for k, mi in enumerate(markers):
    end = markers[k + 1] if k + 1 < len(markers) else N
    spans.append((mi, end))


def addr_of(name, esp_offsets):
    """Resolve `&name` (with casts) to its esp offset.

    Only `&local` terms resolve statically; a bare `v13` is a pointer value
    (the runtime end of the buffer), so leave those unknown.
    """
    if '&' not in name:
        return None
    m = re.search(r'&\s*([A-Za-z_]\w*)', name)
    if not m:
        return None
    return esp_offsets.get(m.group(1))


def term_offset(t, esp_offsets, decl_types, array_names):
    """Evaluate a pointer term to an esp-relative offset, or None.

    Handles `&local`, `&local[N]`, `(cast)&local + N`, `(cast)&local[N] + M`.
    A term naming a pointer *variable* (e.g. `v9` advanced by hand-packing)
    has no static value and returns None.
    """
    t = t.strip()
    # strip leading casts like "(_BYTE *)" / "(char *)" repeatedly
    while True:
        m = re.match(r'^\([^()]*\)\s*(.*)$', t)
        if not m:
            break
        t = m.group(1).strip()
    # A bare local name is a stack address only when Hex-Rays declared it as
    # an inline array; a pointer local instead contains a runtime address.
    m = re.fullmatch(r'([A-Za-z_]\w*)', t)
    if m and m.group(1) in array_names:
        return esp_offsets.get(m.group(1))
    # &local[N] or &local + N
    m = re.match(r'^&\s*([A-Za-z_]\w*)\s*\[\s*(\d+)\s*\]\s*(.*)$', t)
    if m:
        base = esp_offsets.get(m.group(1))
        if base is None:
            return None
        esz = decl_types.get(m.group(1), 1)
        off = base + int(m.group(2)) * esz
        rest = m.group(3).strip()
        if rest:
            mm = re.match(r'^([+-])\s*(\d+)\s*$', rest)
            if not mm:
                return None
            off += int(mm.group(2)) * (1 if mm.group(1) == '+' else -1)
        return off
    m = re.match(r'^&\s*([A-Za-z_]\w*)\s*$', t)
    if m:
        return esp_offsets.get(m.group(1))
    m = re.match(r'^&\s*([A-Za-z_]\w*)\s*([+-])\s*(\d+)\s*$', t)
    if m:
        base = esp_offsets.get(m.group(1))
        if base is None:
            return None
        return base + int(m.group(3)) * (1 if m.group(2) == '+' else -1)
    return None


def eval_size(expr, esp_offsets, decl_types, array_names):
    e = expr.strip()
    if e == '0':
        return 0, 'zero'
    # Hex-Rays preserves C integer suffixes in some call arguments (e.g. 4u).
    # They do not change the numeric value for these non-negative lengths.
    if re.fullmatch(r'\d+[uUlL]*', e):
        return int(re.sub(r'[uUlL]+$', '', e)), 'literal'
    if re.fullmatch(r'0x[0-9A-Fa-f]+[uUlL]*', e):
        return int(re.sub(r'[uUlL]+$', '', e), 16), 'literal'
    # difference of two terms; split at a top-level ' - '
    if '-' in e and not e.startswith('-'):
        parts = e.split('-', 1)
        a = term_offset(parts[0], esp_offsets, decl_types, array_names)
        b = term_offset(parts[1], esp_offsets, decl_types, array_names)
        if a is not None and b is not None:
            return a - b, 'addr_diff'
        if a is None or b is None:
            return None, 'dynamic_ptr'
    return None, 'expr:' + e[:60]


# A function may contain several calls; parse per-function declarations first.
records = []
dynamic_opcode_records = []
wrapper_send_records = []
for (mi, end) in spans:
    addr = fn_marker.match(lines[mi]).group(1)
    # function name from the first signature line after the marker
    fn = '??'
    for j in range(mi + 1, min(mi + 8, end)):
        ln = lines[j]
        if ln.startswith('//') or not ln.strip():
            continue
        m = re.search(r'([A-Za-z_~][\w:~<>]*)\s*\(', ln)
        if m and '(*' not in ln:
            fn = m.group(1)
        break
    # esp offsets of declared locals (collect whole function)
    esp = {}
    dtypes = {}
    array_names = set()
    for j in range(mi, end):
        for dm in decl_re.finditer(lines[j]):
            esp[dm.group(1)] = int(dm.group(3), 16)
            if dm.group(2) is not None:
                array_names.add(dm.group(1))
            # infer element size from the declared type
            head = lines[j].split(dm.group(1) + ';')[0]
            if 'char' in head or '_BYTE' in head:
                dtypes[dm.group(1)] = 1
            elif '__int16' in head or '_WORD' in head:
                dtypes[dm.group(1)] = 2
            elif '_DWORD' in head or 'int' in head or 'float' in head:
                dtypes[dm.group(1)] = 4
            else:
                dtypes[dm.group(1)] = 1
    for j in range(mi, end):
        for m in call_re.finditer(lines[j]):
            args, close_pos = split_call_args(lines[j], m.start() + m.group(0).rfind('('))
            # Function declarations are not calls and have no trailing semicolon.
            if close_pos is None or len(args) < 3 or not re.match(r'\s*;', lines[j][close_pos + 1:]):
                continue
            op_expr, size_expr, buf_expr = args[:3]
            size, src_kind = eval_size(size_expr, esp, dtypes, array_names)
            rec = {
                'fn': fn,
                'addr': addr,
                'line': j + 1,
                'size': size,
                'size_src': src_kind,
                'size_expr': size_expr,
                'buf_expr': buf_expr,
            }
            if LITERAL_RE.fullmatch(op_expr):
                opcode = int(re.sub(r'[uUlL]+$', '', op_expr), 0)
                records.append({'opcode': opcode, **rec})
            else:
                if fn in ('sub_647D60', 'sub_836BF0'):
                    kind = 'caller_supplied_opcode'
                elif addr in ('009898B0', '00A28000') and op_expr == 'v8':
                    kind = 'p2p_route7_relayed_opcode'
                else:
                    kind = 'unclassified_dynamic_opcode'
                dynamic_opcode_records.append({
                    **rec, 'opcode': None, 'opcode_expr': op_expr,
                    'kind': kind,
                })
        for wm in WRAPPER_RE.finditer(lines[j]):
            args, close_pos = split_call_args(lines[j], wm.start() + wm.group(0).rfind('('))
            if close_pos is None or len(args) < 2 or not re.match(r'\s*;', lines[j][close_pos + 1:]):
                continue
            if not LITERAL_RE.fullmatch(args[0]):
                continue
            wrapper_send_records.append({
                'caller_fn': fn,
                'caller_addr': addr,
                'line': j + 1,
                'wrapper': wm.group(1),
                'opcode': int(re.sub(r'[uUlL]+$', '', args[0]), 0),
                'payload_arg': args[1],
                'payload_size': 4,
                'payload_size_evidence': 'wrapper stack diff: &v4 - &v3 (4 bytes)',
            })

records.sort(key=lambda r: (r['opcode'], r['addr'], r['line']))
dynamic_opcode_records.sort(key=lambda r: (r['addr'], r['line']))
wrapper_send_records.sort(key=lambda r: (r['caller_addr'], r['line']))

out_json = 'analysis/tcp_opcodes.json'
out_dynamic = 'analysis/tcp_dynamic_opcodes.json'
out_wrappers = 'analysis/tcp_wrapper_sends.json'
out_txt = 'analysis/tcp_opcodes.txt'
with open(out_json, 'w') as f:
    json.dump(records, f, indent=1)
with open(out_dynamic, 'w') as f:
    json.dump(dynamic_opcode_records, f, indent=1)
with open(out_wrappers, 'w') as f:
    json.dump(wrapper_send_records, f, indent=1)

by_op = collections.defaultdict(list)
for r in records:
    by_op[r['opcode']].append(r)

resolved = sum(1 for r in records if r['size'] is not None)
with open(out_txt, 'w') as f:
    f.write("# TCP cipher-frame stack: sub_C6E600(op, size, buf) call sites\n")
    f.write("# %d call sites, %d distinct opcodes, %d sizes resolved\n\n"
            % (len(records), len(by_op), resolved))
    for op in sorted(by_op):
        rs = by_op[op]
        sizes = sorted({r['size'] for r in rs if r['size'] is not None})
        f.write("OPCODE %d  (sizes: %s)  n=%d\n"
                % (op, ",".join(str(s) for s in sizes) if sizes else "?", len(rs)))
        seen = set()
        for r in rs:
            key = (r['fn'], r['size'])
            if key in seen:
                continue
            seen.add(key)
            f.write("  %s [%s] size=%s (%s) %s\n"
                    % (r['fn'], r['addr'], r['size']
                       if r['size'] is not None else '?',
                       r['size_expr'], r['buf_expr']))

print("wrote %s: %d literal-opcode call sites, %d distinct opcodes, %d sizes resolved"
      % (out_json, len(records), len(by_op), resolved))
print("wrote %s: %d dynamic-opcode call sites" % (out_dynamic, len(dynamic_opcode_records)))
print("wrote %s: %d wrapper call sites with literal opcodes" % (out_wrappers, len(wrapper_send_records)))
