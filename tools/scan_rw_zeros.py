import sys, struct, pathlib
p = pathlib.Path(r"D:\fw203\level_histo\a7c-dualhud\fw\libObj.so")
data = p.read_bytes()
RW_OFF_START = 0x1359000
RW_OFF_END = 0x144d000
seg = data[RW_OFF_START:RW_OFF_END]
print("rw seg file range 0x%X..0x%X len=%d" % (RW_OFF_START, RW_OFF_END, len(seg)))
NEED = 3072
runs = []
i = 0
n = len(seg)
while i < n:
    if seg[i] == 0:
        j = i
        while j < n and seg[j] == 0:
            j += 1
        if j - i >= NEED:
            runs.append((i, j - i))
        i = j
    else:
        i += 1
print("zero runs >= %d: %d" % (NEED, len(runs)))
for off, ln in runs[:20]:
    print("  vaddr 0x%X  len %d" % (RW_OFF_START + off, ln))
# also check trailing bss area beyond file end (seg end may be file end)
print("file size 0x%X, rw seg end 0x%X" % (len(data), RW_OFF_END))
