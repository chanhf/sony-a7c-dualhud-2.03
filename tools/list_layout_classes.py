import re, pathlib, sys
p = pathlib.Path(r"D:\fw203\level_histo\a7c-dualhud\fw\viewUnified2.so")
data = p.read_bytes()
names = {}
for m in re.finditer(rb"LayoutST_[A-Za-z0-9_]{3,60}", data):
    s = m.group().decode()
    names.setdefault(s, m.start())
print("LayoutST_* 共 %d 个：" % len(names))
for s, off in sorted(names.items(), key=lambda kv: kv[1]):
    print("  0x%08X  %s" % (off, s))
# 另外找可能的合并类命名习惯
for pat in (rb"[A-Za-z0-9_]*LEVEL[A-Za-z0-9_]*HIST[A-Za-z0-9_]*", rb"[A-Za-z0-9_]*HIST[A-Za-z0-9_]*LEVEL[A-Za-z0-9_]*"):
    hits = set(m.group().decode(errors="replace") for m in re.finditer(pat, data))
    hits = [h for h in hits if len(h) > 6]
    print("\npattern %s -> %d" % (pat.decode(), len(hits)))
    for h in sorted(hits)[:40]:
        print("   ", h)
