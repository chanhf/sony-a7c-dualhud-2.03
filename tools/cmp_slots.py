"""离线：并排看 slot 0x29（水平仪页）与 slot 0x2A（直方图页）的 60 B 母版块，定位元素 id。

用法：python tools\\cmp_slots.py
"""
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import a7c_uxc_dual as U  # noqa: E402

uxc = U.UXC.read_bytes()
recs = {}
for name, slot in (("0x29 水平仪页", U.SLOT_LEVEL), ("0x2A 直方图页", U.SLOT_HIST)):
    rec, off = U.extract(uxc, slot)
    recs[name] = rec
    tbl, w_end, r_len, cnt, rel, ws, tail = U.parse(rec)
    print("\n== %s == file 0x%X len %d  cnt=%d tab=0x%X w_end=0x%X r_len=0x%X tail=%d"
          % (name, off, len(rec), cnt, tbl, w_end, r_len, len(tail)))
    for i, w in enumerate(ws):
        if len(w) != 60:
            continue
        mid = struct.unpack_from("<I", w, 4)[0]
        last = struct.unpack_from("<I", w, len(w) - 4)[0]
        print("  w%-2d off=0x%03X +0=0x%08X +4=0x%08X 末字=0x%08X" % (i, tbl + rel[i], struct.unpack_from("<I", w, 0)[0], mid, last))

print("\n=== 两块 D1073927 逐字节对比 ===")
def find_block(rec, mid):
    tbl, w_end, r_len, cnt, rel, ws, tail = U.parse(rec)
    for i, w in enumerate(ws):
        if len(w) == 60 and struct.unpack_from("<I", w, 4)[0] == mid:
            return i, w
    return None, None

i1, b1 = find_block(recs["0x29 水平仪页"], 0xD1073927)
i2, b2 = find_block(recs["0x2A 直方图页"], 0xD1073927)
print("页3 块 w%s: %s" % (i1, b1.hex()))
print("页2 块 w%s: %s" % (i2, b2.hex()))
diff = [k for k in range(60) if b1[k] != b2[k]]
print("差异字节位置: %s" % (["0x%02X" % d for d in diff] or "无"))
for d in diff:
    print("  +0x%02X  页3 %02X  页2 %02X" % (d, b1[d], b2[d]))
print("两边是不是四字节互换后者：bswap(页3末字)=0x%08X" %
      struct.unpack("<I", struct.pack(">I", struct.unpack("<I", b1, 56)[0]))[0])

print("\n=== 关键元素 id 在两页里的出现位置 ===")
for pat, label in ((b"\xc9\x94\xce\xa8", "a8cec994 原样"), (b"\xa8\xce\xc9\x94", "a8cec994 反过来"),
                   (b"\x19\xea\xb9\x70", "70b9ea19 原样"), (b"\x70\xb9\xea\x19", "70b9ea19 反过来")):
    for name, rec in recs.items():
        hits = []
        start = 0
        while True:
            k = rec.find(pat, start)
            if k < 0:
                break
            hits.append(k)
            start = k + 1
        print("  %-18s %-12s %s" % (label, name, ["0x%X" % h for h in hits] or "—"))