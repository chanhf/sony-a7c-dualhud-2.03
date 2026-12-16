import pathlib
p = pathlib.Path(r"D:\fw203\level_histo\a7c-dualhud\fw\libObj.so")
data = p.read_bytes()
RX_START = 0x0
RX_END = 0x135A000
seg = data[RX_START:RX_END]
NEED = 4096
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
print("rx seg 0x%X..0x%X zero runs >= %d : %d" % (RX_START, RX_END, NEED, len(runs)))
runs.sort(key=lambda t: -t[1])
for off, ln in runs[:12]:
    print("  vaddr 0x%X  len %d (%.1f KB)  end 0x%X" % (off, ln, ln / 1024.0, off + ln))
