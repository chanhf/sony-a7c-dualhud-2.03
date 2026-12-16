"""直方图页：把两个“画图框”控件尾部的 7 字节挂接条目互换。

依据（tools 里的槽位解析）：
  0x2a 里
    0x9133149F  class 0xe3ee93b9  30 B  （无尾部 7 字节条目）
    0xE4F8642F  class 0xdb5dadfe  37 B  （末尾多 7 B：43 4c 39 a7 01 11 01）
  0x29 里正好相反：0x9133149F 是 37 B（带同样 7 B），0xE4F8642F 是 30 B。
  两页的 7 字节条目 id 都是 0xA7394CC3，只是挂在不同的框上。

假设：这 7 字节就是“这个框里画什么”的挂接（同一份图形元素，按页挂到不同框）。
本载荷做**单变量、等长**实验：在 0x2a 里把这条挂接从 0xE4F8642F 挪到 0x9133149F。
总长度不变，控件数不变，不产生重复引用。
"""
import struct
import pathlib

ROOT = pathlib.Path(r"D:\fw203\level_histo\a7c-dualhud")
UXC = ROOT / "fw" / "viewStlrec.uxc"
OUT = ROOT / "out" / "slot2a_swap7.bin"

SLOT = 0x2A
TAG_BASE = 0x7E008000
A, B = 0x9133149F, 0xE4F8642F
TRAILER = bytes.fromhex("c34c39a7011101")

u = UXC.read_bytes()
cnt = u[0x0C]
base = 0x10 + cnt * 2 + 6
val = struct.unpack_from("<H", u, 0x10 + SLOT * 2)[0]
off = base + val * 4
r_len = struct.unpack_from("<I", u, off + 0x20)[0]
r = bytearray(u[off:off + r_len])

tbl, w_end, rl = struct.unpack_from("<III", r, 0x18)
n = r[tbl]
offs = list(struct.unpack_from("<%dH" % n, r, tbl + 1))
st = [tbl + o for o in offs] + [w_end]
blocks = [bytes(r[st[i]:st[i + 1]]) for i in range(n)]
ids = [struct.unpack_from("<I", b, 4)[0] for b in blocks]

ia, ib = ids.index(A), ids.index(B)
a, b = blocks[ia], blocks[ib]
print("A %#010x %d B: %s" % (A, len(a), a.hex(" ")))
print("B %#010x %d B: %s" % (B, len(b), b.hex(" ")))
assert not a.endswith(TRAILER) and b.endswith(TRAILER), "尾部条目位置与预期不符"
assert len(a) + len(b) == 67

blocks[ia] = a + TRAILER
blocks[ib] = b[:-len(TRAILER)]
print("A' %d B: %s" % (len(blocks[ia]), blocks[ia].hex(" ")))
print("B' %d B: %s" % (len(blocks[ib]), blocks[ib].hex(" ")))

# 重建：头 0x38 字节 + tbl(u8 n) + n×u16 偏移 + 控件区 + 尾部
tail = bytes(r[w_end:rl])
head = bytes(r[:tbl])
new_offs = []
cur = 1 + n * 2          # 偏移是相对 tbl 的：tbl+1 处是 n，随后 n×u16，再后才是控件区
for blk in blocks:
    new_offs.append(cur)
    cur += len(blk)
new_w_end = tbl + cur
body = b"".join(blocks)
out = bytearray(head) + bytes([n]) + b"".join(struct.pack("<H", o) for o in new_offs)
out += body + tail
out = bytearray(out)

struct.pack_into("<I", out, 0x1C, new_w_end)
struct.pack_into("<I", out, 0x20, len(out))
struct.pack_into("<I", out, 0x24, len(out))
print("tbl=%#x n=%d w_end %#x->%#x r_len %d->%d" % (tbl, n, w_end, new_w_end, rl, len(out)))
assert len(out) == rl, "总长度应不变"

# 自检：重新解析
t2, we2, rl2 = struct.unpack_from("<III", out, 0x18)
n2 = out[t2]
of2 = list(struct.unpack_from("<%dH" % n2, out, t2 + 1))
st2 = [t2 + o for o in of2] + [we2]
assert n2 == n and of2 == new_offs and we2 == new_w_end and rl2 == len(out)
assert of2 == sorted(of2)
ids2 = [struct.unpack_from("<I", out, s + 4)[0] for s in st2[:-1]]
assert ids2 == ids, "控件 id 或顺序变了"
assert bytes(out[we2:]) == tail, "尾部被破坏"
print("自检通过：控件顺序不变、尾部不变、总长不变")

payload = struct.pack("<I", TAG_BASE | SLOT) + bytes(out)
OUT.write_bytes(payload)
print("payload %d B  tag=0x%08X -> %s" % (len(payload), TAG_BASE | SLOT, OUT))
