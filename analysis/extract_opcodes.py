#!/usr/bin/env python3
"""Extract packet opcode map + field sequences from the Hex-Rays .c dump."""
import re, sys, json, collections

SRC = "FreeStyleU_DEVM.exe.c"

# calling conventions
CC = r'(?:__thiscall|__cdecl|__stdcall|__fastcall|__usercall|__userpurge|__noreturn)'

fn_re = re.compile(r'^//----- \(([0-9A-Fa-f]+)\)')  # address marker
sig_re = re.compile(r'\b' + CC + r'\b.*?(\w+(?:::\w+)?)\s*\(')  # function name
opcode_send_re = re.compile(r'CPacketComposer::possible_ctor_or_dtor_0\(\s*(\w+)\s*,\s*([^)]+?)\)')
# decomposer read/ctor
opcode_recv_re = re.compile(r'CPacketDecomposer::possible_ctor_or_dtor_0\(\s*(\w+)\s*\)')

# Add (write) helpers used by composer
add_byte  = re.compile(r'sub_C6F680\(\s*(\w+)\s*,\s*([^)]+?)\)')
add_byte2 = re.compile(r'sub_C6F8C0\(\s*(\w+)\s*,\s*([^)]+?)\)')
add_short = re.compile(r'sub_C6F5C0\(\s*(\w+)\s*,\s*([^)]+?)\)')
add_int   = re.compile(r'sub_C6F780\(\s*(\w+)\s*,\s*([^)]+?)\)')
add_int2  = re.compile(r'sub_C6F800\(\s*(\w+)\s*,\s*([^)]+?)\)')
add_float = re.compile(r'sub_C6F880\(\s*(\w+)\s*,\s*([^)]+?)\)')

# Read helpers used by decomposer
rd_byte  = re.compile(r'sub_C6F0E0\(\s*(\w+)\s*,\s*([^)]+?)\)')
rd_byte2 = re.compile(r'sub_C6F320\(\s*(\w+)\s*,\s*([^)]+?)\)')
rd_word  = re.compile(r'sub_C6F140\(\s*(\w+)\s*,\s*([^)]+?)\)')
rd_dword = re.compile(r'sub_C6F1A0\(\s*(\w+)\s*,\s*([^)]+?)\)')
rd_dword2= re.compile(r'sub_C6F200\(\s*(\w+)\s*,\s*([^)]+?)\)')
rd_dword3= re.compile(r'sub_C6F260\(\s*(\w+)\s*,\s*([^)]+?)\)')
rd_dword4= re.compile(r'sub_C6F2C0\(\s*(\w+)\s*,\s*([^)]+?)\)')

def classify_add(line, var):
    for rgx, t in [(add_byte,'byte'),(add_byte2,'byte'),(add_short,'short'),
                   (add_int,'int'),(add_int2,'int'),(add_float,'float')]:
        m = rgx.search(line)
        if m and m.group(1)==var:
            return t, m.group(2).strip()
    return None

def classify_rd(line, var):
    for rgx, t in [(rd_byte,'byte'),(rd_byte2,'byte'),(rd_word,'word'),
                   (rd_dword,'dword'),(rd_dword2,'dword'),(rd_dword3,'dword'),(rd_dword4,'dword')]:
        m = rgx.search(line)
        if m and m.group(1)==var:
            return t, m.group(2).strip()
    return None

print("Parsing...", file=sys.stderr)
current_fn = "??"
current_addr = ""
in_fn = False
brace_depth = 0

# opcode -> set of functions (send)
send_map = collections.defaultdict(set)
# function -> list of (opcode, fields)
fn_packets = collections.defaultdict(list)
# store field detail for a sample of functions (those with opcode)
fn_fieldseq = {}

with open(SRC, 'r', errors='replace') as f:
    for i, line in enumerate(f, 1):
        # function header marker
        m = fn_re.match(line)
        if m:
            current_addr = m.group(1)
            in_fn = True
            brace_depth = 0
            continue
        if in_fn:
            # detect signature line (contains calling convention)
            if re.search(r'\b' + CC + r'\b', line):
                sm = sig_re.search(line)
                if sm:
                    current_fn = sm.group(1)
            # track braces to know when function ends
            brace_depth += line.count('{') - line.count('}')
            if brace_depth <= 0 and '{' in line:
                # function body start; keep current_fn
                pass
            # opcode send
            for mm in opcode_send_re.finditer(line):
                var = mm.group(1)
                op = mm.group(2).strip()
                # strip trailing casts
                opc = op
                try:
                    opval = int(opc) if not opc.startswith('0x') else int(opc,16)
                except:
                    opval = opc
                send_map[opval if not isinstance(opval,str) else opc].add(current_fn)
                fn_packets[current_fn].append((opval if not isinstance(opval,str) else opc, var, i))
            # decomposer read ctor
            for mm in opcode_recv_re.finditer(line):
                var = mm.group(1)
                if current_fn not in fn_fieldseq:
                    fn_fieldseq[current_fn] = {'addr':current_addr,'kind':'recv','fields':[]}
                # capture subsequent read fields until next function (approx by storing var)
        # capture field ops only inside functions we care about (have opcode)
        if current_fn in fn_fieldseq or fn_packets.get(current_fn):
            # write side
            for mm in add_byte.finditer(line):
                if fn_packets.get(current_fn):
                    pass
            # We'll do a second precise pass instead.

print("First pass done. functions with sends:", len(send_map), file=sys.stderr)

# ---- Second precise pass: for functions that contain a composer send, capture field ops ----
# Build set of target functions
target_fns = set()
for fn, lst in fn_packets.items():
    target_fns.add(fn)

# We need to map opcode var -> opcode, then capture AddX(var, arg) and read var.
# Re-scan but only within target_fns, tracking per-function opcode var(s).
print("Second pass...", file=sys.stderr)
current_fn = "??"
in_fn = False
brace_depth = 0
pending_opvar = {}  # var -> opcode (within current fn)

with open(SRC, 'r', errors='replace') as f:
    for i, line in enumerate(f, 1):
        m = fn_re.match(line)
        if m:
            current_fn = "??"
            in_fn = True
            brace_depth = 0
            pending_opvar = {}
            continue
        if in_fn:
            if re.search(r'\b' + CC + r'\b', line):
                sm = sig_re.search(line)
                if sm:
                    current_fn = sm.group(1)
            brace_depth += line.count('{') - line.count('}')
            if current_fn in target_fns:
                # register opcode var
                for mm in opcode_send_re.finditer(line):
                    pending_opvar[mm.group(1)] = mm.group(2).strip()
                # field ops on those vars
                for var in list(pending_opvar.keys()):
                    c = classify_add(line, var)
                    if c:
                        fn_fieldseq.setdefault(current_fn, {'addr':'','kind':'send','ops':[]})
                        fn_fieldseq[current_fn]['ops'].append(('W', c[0], c[1], i))
                # recv ctor var
                for mm in opcode_recv_re.finditer(line):
                    rv = mm.group(1)
                    fn_fieldseq.setdefault(current_fn, {'addr':'','kind':'recv','ops':[]})
                    # mark var for reads; store mapping var->True
                    pending_opvar.setdefault('__recv_'+rv, rv)
                for mm in [rd_byte, rd_byte2, rd_word, rd_dword, rd_dword2, rd_dword3, rd_dword4]:
                    for m2 in mm.finditer(line):
                        rv = m2.group(1)
                        key = '__recv_'+rv
                        if key in pending_opvar:
                            c = classify_rd(line, rv)
                            fn_fieldseq[current_fn]['ops'].append(('R', c[0], c[1], i))

# Output opcode catalog
with open('analysis/opcode_catalog.txt','w') as out:
    for op in sorted(send_map.keys(), key=lambda x:(isinstance(x,int), x)):
        fns = sorted(send_map[op])
        out.write(f"OPCODE {op}: {len(fns)} sender(s)\n")
        for fn in fns:
            out.write(f"    {fn}\n")
print("Wrote analysis/opcode_catalog.txt", file=sys.stderr)

# Output JSON of detail
with open('analysis/opcode_detail.json','w') as out:
    json.dump({'send_map':{str(k):sorted(v) for k,v in send_map.items()},
               'fieldseq':fn_fieldseq}, out, indent=1)
print("Wrote analysis/opcode_detail.json", file=sys.stderr)

# Summary counts
print("Total distinct opcodes (send):", len(send_map), file=sys.stderr)
print("Total sender functions:", len(target_fns), file=sys.stderr)
