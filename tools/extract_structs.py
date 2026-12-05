#!/usr/bin/env python3
"""Extract payload field sequences (Read/Add) + declared types for official handlers."""
import re, json, os, glob

ROOT = "/tmp/fssb"
DECL_RE = re.compile(r'^\s*((?:unsigned\s+|signed\s+)?[A-Za-z_][\w]*(?:\s*[\*])?)\s+([^;{]+);', re.M)

def decl_types(body):
    types = {}
    for m in DECL_RE.finditer(body):
        ty = m.group(1).strip()
        if ty in ('return','if','for','while','switch','else','case','goto','do','break','continue','typedef','struct','class'):
            continue
        for part in m.group(2).split(','):
            part = part.strip()
            dm = re.match(r'([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*(?:=|$)', part)
            if dm:
                types.setdefault(dm.group(1), ty)
    return types

def funcs_from(path):
    s = open(path, encoding='latin-1', errors='replace').read()
    lines = s.splitlines()
    res = {}
    for i, l in enumerate(lines):
        m = re.match(r'^[A-Za-z_][\w:<>~*&\s]*?\b(\w+)\s*::\s*(\w+)\s*\(', l)
        if m and not l.rstrip().endswith(';'):
            name = m.group(2); depth = 0; body = []; j = i
            while j < len(lines):
                body.append(lines[j])
                depth += lines[j].count('{') - lines[j].count('}')
                if depth <= 0 and j > i and '{' in ''.join(body):
                    break
                j += 1
            res.setdefault(name, (os.path.basename(path), '\n'.join(body)))
    return res

def analyze(body):
    types = decl_types(body)
    reads = []
    for m in re.finditer(r'(?:PacketDecomposer|m_pReceivePacketBuffer|Packet)\s*(?:->|\.)\s*(?:Read|GetValue)\s*\(\s*&?\s*(\w+)', body):
        reads.append(m.group(1))
    adds = []
    for m in re.finditer(r'(?:PacketComposer|Packet|packet)\s*(?:->|\.)\s*Add\s*\(\s*(?:&)?\s*(\w+)', body):
        adds.append(m.group(1))
    ids = sorted(set(re.findall(r'CPacketComposer\s+\w+\s*\(\s*(\d+)\s*\)', body)))
    return reads, adds, ids, types

out = {}
for pat in ["program/client/Current/Source/**/*.cpp", "program/server/FSServer_Ver_0_8/**/*.cpp"]:
    for f in glob.glob(os.path.join(ROOT, pat), recursive=True):
        try:
            for fn, (base, body) in funcs_from(f).items():
                r, a, c, t = analyze(body)
                if r or a or c:
                    out.setdefault(fn, []).append({'file': base, 'reads': r, 'adds': a,
                                                   'composer_ids': c, 'types': t})
        except Exception:
            pass
json.dump(out, open('tools/structs.json','w'), indent=1)
print("functions:", len(out))
