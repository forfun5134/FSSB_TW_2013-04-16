#!/usr/bin/env python3
"""
CInterfaceLayer UI receive family + VSLobby relay extractor.

Background (see FORMAT.md §6):
  The TCP cipher-frame receive path is pumped by CInterfaceLayer::sub_5E77E0:
      sub_C6E6A0(&op,&len,Src)  ->  sub_5ECE70(this, op, Src, len)
                                ->  (*(*this + 172))(this, op, Src, len)   [slot 43]
  Slot 43 of every CInterfaceLayer_* vtable is the class's per-layer opcode
  dispatcher (`sub_<VA>(this, u16 op, Src, u16 len)`).

  CLogicLayer_VSLobby::sub_A60CD0 has a `goto LABEL_133` relay for 131 opcodes:
      v3 = (*(*(*(this+12)) + 44))(*(this+12))      // CSystemWin32Imp slot 11
      v7 = (*(*(v3) + 44))(v3, 62)                  // CResourceSysWin32Imp slot 11
      (*(*(v7) + 172))(v7, op, Src, len)            // registry[62] slot 43
  Registry id 62 is the CInterfaceLayer_VSLobby singleton (CGameFactoryImp
  `sub_59B7B0` switch, jump table 0x59E0F4, 108 entries).

Outputs:
  analysis/ui_dispatch.json  - per-layer table: class, vtable, slot43 handler,
                               opcode case set, relay / 5EB290 / 5ECE70 flags
  stdout: VSLobby relay coverage report

Run from repo root:  python3 analysis/extract_ui_dispatch.py
"""
import re, json, struct, sys

DUMP = "FreeStyleU_DEVM.exe.c"
EXE  = "FreeStyleU_DEVM.exe"

# ------------------------------------------------------------------ PE ----
pe = open(EXE, 'rb').read()
pe_off = struct.unpack_from('<I', pe, 0x3c)[0]
nsec = struct.unpack_from('<H', pe, pe_off + 6)[0]
optsz = struct.unpack_from('<H', pe, pe_off + 20)[0]
imagebase = struct.unpack_from('<I', pe, pe_off + 24 + 28)[0]
secs = []
_o = pe_off + 24 + optsz
for _i in range(nsec):
    _s = _o + 40 * _i
    _nm = pe[_s:_s + 8].rstrip(b'\0').decode('latin1')
    _vs, _va, _rs, _ro = struct.unpack_from('<4I', pe, _s + 8)
    secs.append((_nm, _va, _vs, _ro, _rs))

def va_to_off(va):
    rva = va - imagebase
    for nm, sva, svs, ro, rs in secs:
        if sva <= rva < sva + max(svs, rs):
            return ro + (rva - sva)
    return None

def read_u32(va):
    o = va_to_off(va)
    return None if o is None else struct.unpack_from('<I', pe, o)[0]

def is_code_ptr(v):
    return v is not None and 0x401000 <= v < 0xc6d000

# ------------------------------------------------------------- C dump -----
lines = open(DUMP, encoding='latin1').read().split('\n')
N = len(lines)
fn_marker = re.compile(r'^//----- \(([0-9A-Fa-f]+)\)')
markers = [i for i, l in enumerate(lines) if fn_marker.match(l)]
span = {}
fn_addr = []
for k, mi in enumerate(markers):
    end = markers[k + 1] if k + 1 < len(markers) else N
    addr = int(fn_marker.match(lines[mi]).group(1), 16)
    span[addr] = (mi, end)
    fn_addr.append(addr)

def fn_sig(va):
    if va not in span:
        return ""
    s, e = span[va]
    for i in range(s + 1, min(s + 12, e)):
        t = lines[i].strip()
        if t and not t.startswith('//'):
            return t
    return ""

VT_RE = re.compile(r'// ([0-9A-Fa-f]+): using guessed type void \*([\w:<>~]+)::`vftable\'')

def collect_vtables():
    out = {}
    for l in lines:
        m = VT_RE.search(l)
        if m:
            cls = m.group(2)
            if cls not in out:
                out[cls] = int(m.group(1), 16)  # dump prints hex VAs
    return out

VTABLES = collect_vtables()

CASE_RE = re.compile(r'^\s*case\s+(0x[0-9A-Fa-f]+|\d+)u?\s*:')
IFEQ_RE = re.compile(r'\ba2\s*==\s*(0x[0-9A-Fa-f]+|\d+)u?\b')

def case_ops(va):
    """All opcodes explicitly handled by a dispatcher: switch cases + `a2 == N`."""
    if va not in span:
        return set()
    s, e = span[va]
    ops = set()
    for i in range(s, e):
        m = CASE_RE.match(lines[i])
        if m:
            ops.add(int(m.group(1), 0))
            continue
        for m in IFEQ_RE.finditer(lines[i]):
            ops.add(int(m.group(1), 0))
    return ops

def find_fn_by_sig(substr):
    for va in fn_addr:
        if substr in fn_sig(va):
            return va
    return None

# ------------------------------------------- UI layer dispatcher family ---
# Classes whose vtable descends from CInterfaceLayer (prefix is reliable in
# the PyClassInformer names; the base class itself has `_purecall` at slot 43).
def ui_dispatch_table():
    rows = []
    for cls, vt in sorted(VTABLES.items()):
        if not cls.startswith('CInterfaceLayer'):
            continue
        slot43 = read_u32(vt + 43 * 4)
        if not is_code_ptr(slot43):
            continue
        # base CInterfaceLayer's slot 43 is _purecall; skip anything already
        # present in the base vtable by identity check below.
        rows.append({
            'class': cls,
            'vtable': '0x%08X' % vt,
            'slot43': '0x%08X' % slot43,
            'fn': 'sub_%X' % slot43,
            'cases': sorted(case_ops(slot43)),
        })
    return rows

def dedupe_by_slot43(rows):
    """Many thin layers reuse the same slot-43 body as another class; keep a
    primary row (shortest class name) and list the aliases."""
    by = {}
    for r in rows:
        by.setdefault(r['fn'], []).append(r['class'])
    out = []
    for r in rows:
        if r['class'] != by[r['fn']][0]:
            continue
        rr = dict(r)
        rr['aliases'] = by[r['fn']][1:]
        out.append(rr)
    return out, by

# ------------------------------------------ VSLobby relay (CLogicLayer) ---
def vslobby_relay():
    """sub_A60CD0: cases that route to LABEL_133 (the id-62 relay)."""
    va = 0xA60CD0
    s, e = span[va]
    body = lines[s:e]
    # find label line and the single vcall+172 inside it
    lbl = None
    for i, l in enumerate(body):
        if l.strip().startswith('LABEL_133:'):
            lbl = i
            break
    relay_ops = set()
    NUM = r'(?:0x[0-9A-Fa-f]+|\d+)'
    NUMU = NUM + r'u?'
    def num(x):
        return int(x.rstrip('uU'), 0)
    for i, l in enumerate(body):
        if 'goto LABEL_133' not in l:
            continue
        # Form A: stacked `case N:` labels immediately above the goto.
        found_case = False
        j = i - 1
        while j >= 0:
            t = body[j].strip()
            m = CASE_RE.match(t)
            if m:
                relay_ops.add(int(m.group(1), 0))
                found_case = True
                j -= 1
                continue
            if t.startswith('case ') or t.startswith('default'):
                break
            if t == '' or t == '{' or t == '}':
                j -= 1
                continue
            break
        if found_case:
            continue
        # Form B: `if (v8 == N [|| v8 == M || v8 > A && v8 <= B]) goto LABEL_133;`
        # Collect the condition text from the goto up to the enclosing `if (`.
        cond_lines = []
        j = i
        while j >= 0 and (i - j) < 12:
            t = body[j]
            cond_lines.append(t)
            if 'if (' in t or 'if(' in t:
                break
            # a preceding bare statement means this goto is not inside a
            # condition expression -> stop.
            if j < i and (';' in t or 'goto ' in t or t.strip() == '}'):
                cond_lines = []
                break
            j -= 1
        cond = ' '.join(cond_lines)
        for m in re.finditer(r'v8\s*==\s*(' + NUMU + r')', cond):
            relay_ops.add(num(m.group(1)))
        for m in re.finditer(r'v8\s*>\s*(' + NUMU + r')\s*&&\s*\(unsigned __int16\)v8\s*<=\s*(' + NUMU + r')', cond):
            lo = num(m.group(1)) + 1
            hi = num(m.group(2))
            relay_ops.update(range(lo, hi + 1))
        if not cond_lines and not re.search(r'v8\s*==', cond):
            # bare `goto LABEL_133;` inside a case body already handled by
            # the caller; nothing to add.
            pass
    return va, relay_ops, (lbl is not None)

def relay_type_check(relay_va):
    """Verify the LABEL_133 body is the `(*(*x+44))(x,62)` + slot-172 call."""
    s, e = span[relay_va]
    body = lines[s:e]
    for i, l in enumerate(body):
        if l.strip().startswith('LABEL_133:'):
            blk = '\n'.join(body[i:i + 16])
            has_id62 = ', 62)' in blk
            has_172 = '+ 172)' in blk
            has_44 = '+ 44)' in blk
            return has_id62 and has_172 and has_44
    return False

# ------------------------------------------------------------- report -----
def main():
    rows_raw = ui_dispatch_table()
    # base class row (slot 43 = _purecall) is not a dispatcher
    base_vt = VTABLES.get('CInterfaceLayer')
    base_s43 = read_u32(base_vt + 43 * 4) if base_vt else None
    rows_raw = [r for r in rows_raw if int(r['fn'][4:], 16) != base_s43]
    rows, aliases = dedupe_by_slot43(rows_raw)

    # helper dispatchers that are not bound to a single layer class
    helper_va = {'5EB290': 0x5EB290, '5ECE70': 0x5ECE70}
    helper_info = {}
    for nm, va in helper_va.items():
        if va in span:
            s, e = span[va]
            callers = []
            for a in fn_addr:
                if a == va:
                    continue
                ss, ee = span[a]
                if any(re.search(r'\bsub_' + nm + r'\s*\(', lines[i]) for i in range(ss, ee)):
                    # skip the function's own declaration line
                    if any(re.search(r'\bsub_' + nm + r'\s*\(', lines[i]) for i in range(ss, min(ss + 12, ee))
                           if not lines[i].strip().startswith('//')):
                        continue
                    callers.append('%s %s' % ('sub_%X' % a, fn_sig(a)[:70]))
            helper_info[nm] = {
                'fn': 'sub_%X' % va,
                'sig': fn_sig(va),
                'cases': sorted(case_ops(va)),
                'callers': callers,
            }

    relay_va, relay_ops, has_lbl = vslobby_relay()
    relay_ok = relay_type_check(relay_va)

    vs_va = 0xA879E0
    vs_ops = case_ops(vs_va)
    b_ops = case_ops(0x5EB290)
    u_ops = case_ops(0x5ECE70)

    covered = relay_ops & (vs_ops | b_ops | u_ops)
    uncovered = sorted(relay_ops - (vs_ops | b_ops | u_ops))

    out = {
        'vslobby_relay': {
            'fn': 'sub_%X' % relay_va,
            'label': 'LABEL_133',
            'relay_count': len(relay_ops),
            'relay_ops': sorted(relay_ops),
            'id_62_relay_verified': relay_ok,
            'target_slot': 43,
            'registry_id': 62,
            'registry_class': 'CInterfaceLayer_VSLobby',
        },
        'ui_family': rows,
        'helpers': helper_info,
        'vslobby_coverage': {
            'A879E0_cases': len(vs_ops),
            'A879E0_in_relay': len(vs_ops & relay_ops),
            '5EB290_cases': len(b_ops),
            '5EB290_in_relay': len(b_ops & relay_ops),
            '5ECE70_cases': len(u_ops),
            '5ECE70_in_relay': len(u_ops & relay_ops),
            'relay_covered': len(covered),
            'relay_uncovered': uncovered,
            'union_ui_cases': len(vs_ops | b_ops | u_ops),
        },
    }

    json.dump(out, open('analysis/ui_dispatch.json', 'w'), indent=1)

    print("UI layer dispatchers (slot 43): %d unique / %d classes" % (len(rows), sum(1 + len(r['aliases']) for r in rows)))
    print("VSLobby relay: %d opcodes (LABEL_133 id-62 relay verified=%s)" % (len(relay_ops), relay_ok))
    print("  coverage: A879E0 %d (relay %d) | 5EB290 %d (relay %d) | 5ECE70 %d (relay %d)" % (
        len(vs_ops), len(vs_ops & relay_ops), len(b_ops), len(b_ops & relay_ops),
        len(u_ops), len(u_ops & relay_ops)))
    print("  covered %d / uncovered %d: %s" % (len(covered), len(uncovered), uncovered))
    for nm, info in helper_info.items():
        print("  %s: %d cases, %d callers" % (nm, len(info['cases']), len(info['callers'])))
    print("wrote analysis/ui_dispatch.json")

if __name__ == '__main__':
    main()
