"""离线：给一个函数偏移，搜出所有指向它的指针（找 vtable / 回调注册）。

用法：python tools\\find_ptr.py 0x4BE148 [--mod vu2]
"""
import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODS = {"vu2": (os.path.join(ROOT, "fw", "viewUnified2.so"), 0x155E6000),
        "libobj": (os.path.join(ROOT, "fw", "libObj.so"), 0x05D00000)}

args = [x for x in sys.argv[1:] if not x.startswith("--")]
name = "vu2"
if "--mod" in sys.argv:
    name = sys.argv[sys.argv.index("--mod") + 1]
off = int([x for x in args if x.startswith("0x") and not x.startswith("0x155")][0], 0)

path, link_base = MODS[name]
data = open(path, "rb").read()

targets = {"绝对(含thumb)": link_base + off + 1,
           "绝对(无thumb)": link_base + off,
           "相对(含thumb)": off + 1,
           "相对(无thumb)": off}
print("%s  函数 0x%X（链接基址 0x%X）" % (os.path.basename(path), off, link_base))
for label, v in targets.items():
    pat = struct.pack("<I", v)
    hits, start = [], 0
    while len(hits) < 8:
        k = data.find(pat, start)
        if k < 0:
            break
        hits.append(k)
        start = k + 1
    if hits:
        print("  %-14s = 0x%08X  %s" % (label, v, ", ".join("0x%X" % h for h in hits)))