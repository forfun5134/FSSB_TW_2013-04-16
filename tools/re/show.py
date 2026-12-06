#!/usr/bin/env python3
import sys, re, bisect, json, os

import os as _os
HERE = _os.path.dirname(_os.path.abspath(__file__))

C_FILE = _os.path.join(_os.path.dirname(_os.path.dirname(HERE)), 'FreeStyleU_DEVM.exe.c')
CACHE = _os.path.join(HERE, 'index.json')

def load_index():
    if os.path.exists(CACHE):
        with open(CACHE) as f:
            data = json.load(f)
        return data['starts'], data['funcs']
    starts = []
    funcs = []
    with open(C_FILE, encoding='utf-8', errors='replace') as f:
        lines = f.readlines()
    for i, line in enumerate(lines):
        if line.startswith('//----- ('):
            m = re.match(r'//----- \(([0-9A-Fa-f]+)\)', line)
            addr = m.group(1).upper() if m else '????????'
            sig = []
            j = i + 1
            while j < len(lines) and j < i + 8:
                sig.append(lines[j].rstrip('\n'))
                if lines[j].startswith('{'):
                    break
                j += 1
            # find end of function: next //----- ( line (functions are contiguous)
            starts.append(i)
            funcs.append({'line': i+1, 'addr': addr, 'sig': ' '.join(sig)})
    for k in range(len(funcs)-1):
        funcs[k]['end_line'] = funcs[k+1]['line'] - 1
    funcs[-1]['end_line'] = len(lines)
    with open(CACHE, 'w') as f:
        json.dump({'starts': starts, 'funcs': funcs}, f)
    return starts, funcs

def get_func_lines(func):
    with open(C_FILE, encoding='utf-8', errors='replace') as f:
        for i, line in enumerate(f, 1):
            if i >= func['line']:
                if i > func['end_line']:
                    break
                # strip trailing //----- separator lines at the end
                yield f"{i}: {line}"

if __name__ == '__main__':
    starts, funcs = load_index()
    q = sys.argv[1]
    for fn in funcs:
        if q.upper() in fn['addr'].upper() or q.lower() in fn['sig'].lower():
            print(f"=== {fn['addr']} (lines {fn['line']}-{fn['end_line']}) ===")
            txt = ''.join(get_func_lines(fn))
            # remove trailing blank //--- lines
            txt = re.sub(r'(\n\d+: //-+\s*)+\Z', '\n', txt)
            print(txt)
