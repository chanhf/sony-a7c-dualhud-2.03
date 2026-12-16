"""打印 viewStlrec.uxc 每个槽的 tag / 记录偏移 / 控件数（只读）。"""
import struct
import sys

UXC = sys.argv[1] if len(sys.argv) > 1 else r"D:\fw203\level_histo\a7c-dualhud\fw\viewStlrec.uxc"
u = open(UXC, "rb").read()
cnt = u[0x0C]
base = 0x10 + cnt * 2 + 6
print("len=%d cnt=%d base=%#x" % (len(u), cnt, base))
for slot in range(cnt):
    val = struct.unpack_from("<H", u, 0x10 + slot * 2)[0]
    off = base + val * 4
    if off + 0x28 > len(u):
        print("slot %#04x  off=%#x  越界" % (slot, off))
        continue
    tag = struct.unpack_from("<I", u, off - 4)[0]
    tbl = struct.unpack_from("<I", u, off + 0x18)[0]
    w_end = struct.unpack_from("<I", u, off + 0x1C)[0]
    r_len = struct.unpack_from("<I", u, off + 0x20)[0]
    n = u[off + tbl] if off + tbl < len(u) else -1
    print("slot %#04x  tag=%#010x  off=%#06x  tbl=%#06x  w_end=%#06x  r_len=%5d  ctrl=%d"
          % (slot, tag, off, tbl, w_end, r_len, n))
