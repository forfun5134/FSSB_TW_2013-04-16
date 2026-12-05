#!/usr/bin/env python3
"""Extract payload field sequences (reads/adds), composer ids and declared types
for official client/server packet handlers.  Handles both the server style
(m_pReceivePacketBuffer->Read / CPacketComposer::Add) and the client macro style
(B_PACKET_GET_VALUE / B_BUF_ADD_VALUE / B_COM_SEND ...).
"""
import re, json, os, glob

ROOT = "/tmp/fssb"
# `[...];` *or* `[...] = {0,};` — the brace-initialised form used by
# BYTE byAckMsg[SIZEOF_ACKMSG] = {0,} used to be dropped, leaving 6382's
# payload without a type.
DECL_RE = re.compile(r'^\s*((?:unsigned\s+|signed\s+)?[A-Za-z_][\w]*(?:\s*[\*])?)\s+([^;{]+?)(?:\s*=\s*\{[^}]*\})?;', re.M)

def strip_comments(s):
    s = re.sub(r'/\*.*?\*/', '', s, flags=re.S)
    s = re.sub(r'//[^\n]*', '', s)
    return s

def decl_types(body):
    types = {}
    for m in DECL_RE.finditer(body):
        ty = m.group(1).strip()
        if ty in ('return', 'if', 'for', 'while', 'switch', 'else', 'case', 'goto',
                  'do', 'break', 'continue', 'typedef', 'struct', 'class', 'delete'):
            continue
        for part in m.group(2).split(','):
            part = part.strip()
            dm = re.match(r'([A-Za-z_]\w*)\s*(\[[^\]]*\])?\s*(?:=|$)', part)
            if dm:
                dim = dm.group(2) or ''
                types.setdefault(dm.group(1), ty + (' ' + dim if dim else ''))
    return types

def strip_cast(s):
    s = s.strip()
    s = re.sub(r'^\(\s*(?:PBYTE|BYTE\s*\*|char\s*\*|unsigned\s+char\s*\*|LPSTR|LPCSTR)\s*\)', '', s)
    return s.strip()

def funcs_from(path):
    s = open(path, encoding='latin-1', errors='replace').read()
    lines = s.splitlines()
    res = {}
    for i, l in enumerate(lines):
        # allow leading indentation: CProcessPacket.cpp wraps its two
        # Process_AntiCPSvrAck / Process_AntiCpGuidReq bodies in #ifdef/#else,
        # so the definitions are tab-indented and used to be skipped.
        m = re.match(r'^\s*[A-Za-z_][\w:<>~*&\s]*?\b(\w+)\s*::\s*(\w+)\s*\(', l)
        if m and not l.rstrip().endswith(';'):
            name = m.group(2)
            depth = 0
            body = []
            j = i
            while j < len(lines):
                body.append(lines[j])
                depth += lines[j].count('{') - lines[j].count('}')
                if depth <= 0 and j > i and '{' in ''.join(body):
                    break
                j += 1
            res.setdefault(name, (os.path.basename(path), '\n'.join(body)))
    return res

CAST = r'(?:\(\s*(?:PBYTE|BYTE\s*\*|char\s*\*|unsigned\s+char\s*\*|LPSTR|LPCSTR|void\s\*|PVOID)\s*\)\s*)?'
# read patterns
READ_PATTERNS = [
    re.compile(r'(?:m_pReceivePacketBuffer|PacketDecomposer|Packet|m_pDecomposer)\s*->\s*Read\s*\(\s*' + CAST + r'&?\s*([A-Za-z_]\w*)'),
    re.compile(r'(?:m_pReceivePacketBuffer|PacketDecomposer|Packet|m_pDecomposer)\s*->\s*GetValue\s*\(\s*' + CAST + r'&?\s*([A-Za-z_]\w*)'),
    re.compile(r'\.\s*Read\s*\(\s*' + CAST + r'&?\s*([A-Za-z_]\w*)'),
]
# macro read: B_PACKET_GET_VALUE(x) / B_COM_GET_VALUE(x) / B_P2P_GET_VALUE(x)
MACRO_READ = re.compile(r'\bB_(?:PACKET|COM|P2P)_GET_(?:VALUE|STRING|CHARS|STRUCTURE)\s*\(\s*([A-Za-z_]\w*)')
MACRO_READ_ARRAY = re.compile(r'\bB_(?:PACKET|COM|P2P)_GET_ARRAY\s*\(\s*([A-Za-z_]\w*)')

# add patterns
ADD_PATTERNS = [
    re.compile(r'(?:PacketComposer|Packet|packet|m_pSendPacketBuffer|pComposer)\s*(?:->|\.)\s*Add\s*\(\s*' + CAST + r'&?\s*([A-Za-z_]\w*)'),
]
MACRO_ADD = re.compile(r'\bB_(?:BUF|COM|P2P)_ADD_(?:VALUE|STRING|CHARS|STRUCTURE)\s*\(\s*([A-Za-z_]\w*)')
MACRO_ADD_ARRAY = re.compile(r'\bB_(?:BUF|COM|P2P)_ADD_ARRAY\s*\(\s*([A-Za-z_]\w*)')

# composer id patterns
ID_PATTERNS = [
    re.compile(r'CPacketComposer\s+\w+\s*\(\s*([A-Za-z_]\w*|\d+)\s*\)'),
    re.compile(r'\bB_COM_SEND\s*\(\s*[^,]+,\s*([A-Za-z_]\w*)\s*\)'),
    re.compile(r'\bB_BUF_SEND\s*\(\s*([A-Za-z_]\w*)\s*\)'),
    re.compile(r'\bTCPClientSend\s*\(\s*([A-Za-z_]\w*)\s*,'),
    re.compile(r'->\s*Command\s*\(\s*([A-Za-z_]\w*)\s*,'),
    re.compile(r'\bB_P2P_SENDHOST\s*\(\s*[^)]*\)'),
    re.compile(r'\bB_P2P_BROADCAST\s*\(\s*[^)]*\)'),
]

def analyze(body):
    body = strip_comments(body)
    types = decl_types(body)
    reads, adds, ids = [], [], []
    for pat in READ_PATTERNS:
        for m in pat.finditer(body):
            v = m.group(1)
            if v not in types and v not in ('sizeof',):
                pass
            reads.append(v)
    for m in MACRO_READ.finditer(body):
        reads.append(m.group(1))
    for m in MACRO_READ_ARRAY.finditer(body):
        reads.append(m.group(1) + '[]')
    for pat in ADD_PATTERNS:
        for m in pat.finditer(body):
            adds.append(m.group(1))
    for m in MACRO_ADD.finditer(body):
        adds.append(m.group(1))
    for m in MACRO_ADD_ARRAY.finditer(body):
        adds.append(m.group(1) + '[]')
    for pat in ID_PATTERNS:
        for m in pat.finditer(body):
            ids.append(m.group(1))
    # de-dup preserving order
    def dd(xs):
        seen = set(); out = []
        for x in xs:
            if x not in seen:
                seen.add(x); out.append(x)
        return out
    return dd(reads), dd(adds), dd(ids), types

out = {}
global_types = {}
files = []
for pat in ["program/client/Current/Source/**/*.cpp",
            "program/client/Current/Source/**/*.h",
            "program/server/FSServer_Ver_0_8/**/*.cpp",
            "program/server/FSServer_Ver_0_8/**/*.h"]:
    files += glob.glob(os.path.join(ROOT, pat), recursive=True)
for f in files:
    try:
        raw = strip_comments(open(f, encoding='latin-1', errors='replace').read())
        for k, v in decl_types(raw).items():
            global_types.setdefault(k, v)
        for fn, (base, body) in funcs_from(f).items():
            r, a, c, t = analyze(body)
            if r or a or c:
                out.setdefault(fn, []).append({'file': base, 'reads': r, 'adds': a,
                                               'composer_ids': c, 'types': t})
    except Exception as e:
        pass
json.dump(out, open('tools/structs2.json', 'w'), indent=1)
json.dump(global_types, open('tools/global_types.json', 'w'), indent=1)
print("functions:", len(out), "global types:", len(global_types))
