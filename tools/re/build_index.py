#!/usr/bin/env python3
"""Rebuild static index artifacts from FreeStyleU_DEVM.exe.c.

Outputs (into tools/re/):
  - index.json   : {'starts': [0-based //----- line idx], 'funcs': [{line, addr, sig, end_line}]}
  - defs.txt     : one line per function: '<start_line>\t<header>\t<sig>'
  - xrefs.json   : {'callers': {callee_idx_str: [caller_idx, ...]}, 'callees': {...}}
  - classes.txt  : sorted unique C++ class/struct names seen in PyClassInformer comments & RTTI-like sigs
"""
import json, os, re, time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
C_FILE = os.path.join(ROOT, 'FreeStyleU_DEVM.exe.c')

HDR_RE = re.compile(r'^//----- \(([0-9A-Fa-f]{8})\) -')
CLS_RE = re.compile(r'virtual method of ([A-Za-z_]\w*)')


def main():
    t0 = time.time()
    with open(C_FILE, encoding='utf-8', errors='replace') as f:
        lines = f.readlines()

    starts = []
    funcs = []
    for i, line in enumerate(lines):
        if line.startswith('//----- ('):
            m = HDR_RE.match(line)
            if not m:
                continue
            addr = m.group(1).upper()
            sig_parts = []
            j = i + 1
            while j < len(lines) and j < i + 8:
                sig_parts.append(lines[j].rstrip('\n'))
                if lines[j].startswith('{'):
                    break
                j += 1
            starts.append(i)
            funcs.append({'line': i + 1, 'addr': addr, 'sig': ' '.join(sig_parts), '_hdr': line.rstrip('\n')})

    n = len(funcs)
    for k in range(n):
        # Match show.py convention: end just before next '//----- (' header line
        funcs[k]['end_line'] = (funcs[k + 1]['line'] - 1) if k + 1 < n else len(lines)

    addr2idx = {fn['addr']: i for i, fn in enumerate(funcs)}
    name2idx = {}
    for i, fn in enumerate(funcs):
        m = re.search(r'\b(sub_[0-9A-Fa-f]+|[A-Za-z_]\w*)\s*(?:@<[^>]*>)?\s*\(', fn['sig'])
        if m:
            name2idx.setdefault(m.group(1), i)
    # Hex-Rays demangled names like CLogicLayer_Game::sub_A1CBE0 -> also index by sub_A1CBE0
    for i, fn in enumerate(funcs):
        for m in re.finditer(r'\b(sub_[0-9A-Fa-f]+)\b', fn['sig']):
            name2idx[m.group(1)] = i

    tok_re = re.compile(r'\b(sub_[0-9A-Fa-f]+)\b')
    callers = {}
    callees = {}
    classes = set()

    with open(os.path.join(HERE, 'defs.txt'), 'w', encoding='utf-8') as defs:
        for i, fn in enumerate(funcs):
            defs.write(f"{fn['line']}\t{fn['_hdr']}\t{fn['sig']}\n")
            for c in CLS_RE.findall(fn['sig']):
                classes.add(c)
            body = ''.join(lines[fn['line'] - 1:fn['end_line']])
            targets = []
            seen = set()
            for m in tok_re.finditer(body):
                t = name2idx.get(m.group(1))
                if t is not None and t != i and t not in seen:
                    seen.add(t)
                    targets.append(t)
            if targets:
                targets.sort()
                callees[str(i)] = targets
                for t in targets:
                    callers.setdefault(str(t), []).append(i)

    for fn in funcs:
        del fn['_hdr']

    with open(os.path.join(HERE, 'index.json'), 'w', encoding='utf-8') as f:
        json.dump({'starts': starts, 'funcs': funcs}, f)
    with open(os.path.join(HERE, 'xrefs.json'), 'w', encoding='utf-8') as f:
        json.dump({'callers': callers, 'callees': callees}, f)
    with open(os.path.join(HERE, 'classes.txt'), 'w', encoding='utf-8') as f:
        for c in sorted(classes):
            f.write(c + '\n')

    print(f"Indexed {n} functions in {time.time() - t0:.1f}s -> index.json, defs.txt, xrefs.json, classes.txt")


if __name__ == '__main__':
    main()
