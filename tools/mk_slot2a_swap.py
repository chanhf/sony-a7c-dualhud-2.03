"""生成“直方图页：水平仪与直方图容器互换子节点”载荷。

依据（tools/_tmp_masters.py 实测）：
  0x2a（直方图页）: 0xD1083927 -> 0x8A6A3EEB(水平仪表) ; 0x6C68345E -> 0x064A2EF8
  0x29（水平仪页）: 0x6C68345E -> 0x8A6A3EEB              ; 0xD1133927 -> 0x064A2EF8
所以在 0x2a 里把这两个 60 B 控件的最后一个 dword（子节点 id）互换：
  0xD1083927 -> 0x064A2EF8
  0x6C68345E -> 0x8A6A3EEB
保持“一对一”，不产生重复引用；长度与结构完全不变。
"""
import struct
import pathlib

ROOT = pathlib.Path(r"D:\fw203\level_histo\a7c-dualhud")
u = (ROOT / "fw" / "viewStlrec.uxc").read_bytes()
OUT = ROOT / "out" / "slot2a_swap.bin"
SLOT = 0x2A
TAG_BASE = 0x7E008000
A, B = 0x6C68345E, 0xD1083927

cnt = u[0x0C]
base = 0x10 + cnt * 2 + 6
val = struct.unpack_from("<H", u, 0x10 + SLOT * 2)[0]
off = base + val * 4
ln = struct.unpack_from("<I", u, off + 0x20)[0]
rec = bytearray(u[off:off + ln])

tbl, w_end, r_len = struct.unpack_from("<III", rec, 0x18)
n = rec[tbl]
offs = list(struct.unpack_from("<%dH" % n, rec, tbl + 1))
st = [tbl + o for o in offs] + [w_end]
pos = {}
for i in range(n):
    w = bytes(rec[st[i]:st[i + 1]])
    wid = struct.unpack_from("<I", w, 4)[0]
    pos[wid] = st[i]

assert A in pos and B in pos
ca = struct.unpack_from("<I", rec, pos[A] + 56)[0]
cb = struct.unpack_from("<I", rec, pos[B] + 56)[0]
print("互换前: 0x%08X -> 0x%08X ; 0x%08X -> 0x%08X" % (A, ca, B, cb))
struct.pack_into("<I", rec, pos[A] + 56, cb)
struct.pack_into("<I", rec, pos[B] + 56, ca)
na = struct.unpack_from("<I", rec, pos[A] + 56)[0]
nb = struct.unpack_from("<I", rec, pos[B] + 56)[0]
print("互换后: 0x%08X -> 0x%08X ; 0x%08X -> 0x%08X" % (A, na, B, nb))

# 自检：长度/结构不变
t2, we2, rl2 = struct.unpack_from("<III", rec, 0x18)
assert (t2, we2, rl2, rec[t2]) == (tbl, w_end, r_len, n), "结构被破坏"
offs2 = list(struct.unpack_from("<%dH" % n, rec, tbl + 1))
assert offs2 == offs

payload = struct.pack("<I", TAG_BASE | SLOT) + bytes(rec)
print("payload %d B  tag=0x%08X" % (len(payload), TAG_BASE | SLOT))
OUT.write_bytes(payload)
print("wrote", OUT)
