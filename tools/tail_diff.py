import struct, pathlib

UXC = pathlib.Path(r"D:\fw203\level_histo\a7c-dualhud\fw\viewStlrec.uxc")
data = UXC.read_bytes()


def rec(off):
    tbl_off, w_end, r_len = struct.unpack_from("<III", data, off + 0x18)
    tbl = off + tbl_off
    n = data[tbl]
    return tbl, n, w_end, r_len


def body(off, end):
    return data[off:end]


t29, n29, we29, rl29 = rec(0x2E10)
t2a, n2a, we2a, rl2a = rec(0x38F8)
print("0x29 tbl=0x%X n=%d r_len=%d w_end=0x%X" % (t29, n29, rl29, we29))
print("0x2a tbl=0x%X n=%d r_len=%d w_end=0x%X" % (t2a, n2a, rl2a, we2a))

b29 = body(0x2E0C, 0x2E0C + rl29 + 4)
b2a = body(0x38F4, 0x38F4 + rl2a + 4)
print("raw len 0x29=%d 0x2a=%d" % (len(b29), len(b2a)))

tail29 = data[t29 + 81: t29 + 81 + (rl29 - (t29 - 0x2E0C) - 81)]
tail2a = data[t2a + 81: t2a + 81 + (rl2a - (t2a - 0x38F4) - 81)]
print("tail len 0x29=%d 0x2a=%d  (6n=%d/%d)" % (len(tail29), len(tail2a), 6 * n29, 6 * n2a))
print()
print("0x29 tail hex:")
print(" ".join("%02x" % b for b in tail29))
print()
print("0x2a tail hex:")
print(" ".join("%02x" % b for b in tail2a))
print()
# 找 4 字节 id 形式 0xd1xxxxxx
import re
for name, tb in (("0x29", tail29), ("0x2a", tail2a)):
    ids = set()
    for i in range(len(tb) - 3):
        v = struct.unpack_from("<I", tb, i)[0]
        if (v & 0xFF000000) == 0xD1000000:
            ids.add(v)
    print("%s 里的 0xd1XXXXXX id: %s" % (name, ", ".join("0x%08X" % v for v in sorted(ids))))
