import re, sys
path = "FreeStyleU_DEVM.exe.c"
addr = sys.argv[1]
nmax = int(sys.argv[2]) if len(sys.argv) > 2 else 220
with open(path, "r", errors="replace") as f:
    lines = f.readlines()
# find fn start: line containing the address marker or "sub_ADDR("
start = None
for i, l in enumerate(lines):
    if re.search(r"//----- \(\w+ sub_%s\b" % addr, l) or re.search(r"// \(int.*sub_%s\(" % addr, l):
        start = i
        break
if start is None:
    # fallback: signature line
    for i, l in enumerate(lines):
        if re.search(r"sub_%s\(" % addr, l) and ("__thiscall" in l or "__cdecl" in l or "__stdcall" in l):
            start = i
            break
if start is None:
    print("NOT FOUND")
    sys.exit(1)
# find next fn marker
end = len(lines)
for j in range(start + 1, len(lines)):
    if re.match(r"//----- \(", lines[j]):
        end = j
        break
print("range: lines %d-%d (fn %d lines)" % (start + 1, end, end - start))
seg = lines[start:end]
# print case-relevant subset: from first 'case ' or switch, else whole fn head
out = seg[:nmax]
for k, l in enumerate(out):
    print("%d:%s" % (start + 1 + k, l.rstrip()))
