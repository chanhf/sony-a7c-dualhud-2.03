"""离线：在固件库里搜 4 字节 id（小端/大端都搜），报告命中偏移与所在段。

用法：python tools\\find_id.py 0x70B9EA19 0x94C9CEA8
"""
import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FILES = [("libObj.so", os.path.join(ROOT, "fw", "libObj.so"), 0x1359148),
         ("viewUnified2.so", os.path.join(ROOT, "fw", "viewUnified2.so"), 0xAE52D0)]

for arg in sys.argv[1:]:
    v = int(arg, 0)
    pats = [("<LE", struct.pack("<I", v)), (">BE", struct.pack(">I", v))]
    print("\n=== id 0x%08X ===" % v)
    for name, path, text_size in FILES:
        data = open(path, "rb").read()
        for label, pat in pats:
            hits = []
            start = 0
            while len(hits) < 12:
                k = data.find(pat, start)
                if k < 0:
                    break
                hits.append(k)
                start = k + 1
            if hits:
                seg = ["text" if h < text_size else "data/bss" for h in hits]
                print("  %-16s %s %s" % (name, label,
                                         ", ".join("0x%X(%s)" % (h, s) for h, s in zip(hits, seg))))