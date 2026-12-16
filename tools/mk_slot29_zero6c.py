"""生成“水平仪页：把 0x6C68345E 收成 0×0（子节点保持 0x8A6A3EEB）”的载荷。

目的：只动“尺寸”一个变量，判别 0x6C68345E→0x8A6A3EEB 这个子树到底是
「水平仪」还是「底部三要素参数栏」。

字节依据（同一控件 0x6C68345E 两页对照，长度都是 60 B）：
  [36:38] x          = 00 00
  [38:40] w          = 80 02 (640)  ← 0x2a 里是 00 00
  [40:42] y          = 08 00
  [42]    flags      = 00
  [43:45] h          = e0 01 (480)  ← 0x2a 里是 00 00
  [56:60] child id   = 0x8A6A3EEB

所以 0×0 = 只把 [38:40] 与 [43:45] 清 0，其余（含 child）一字不改。
0x2a 那份的 child 是 0x064A2EF8，而它**不在 0x29 的控件集里**，不能照搬。
"""
import struct
import pathlib

ROOT = pathlib.Path(r"D:\fw203\level_histo\a7c-dualhud")
UXC = ROOT / "fw" / "viewStlrec.uxc"
OUT = ROOT / "out" / "slot29_zero6c.bin"

SLOT = 0x29
WID = 0x6C68345E
TAG_BASE = 0x7E008000

u = UXC.read_bytes()
cnt = u[0x0C]
base = 0x10 + cnt * 2 + 6


def rec(slot):
    val = struct.unpack_from("<H", u, 0x10 + slot * 2)[0]
    off = base + val * 4
    ln = struct.unpack_from("<I", u, off + 0x20)[0]
    return bytearray(u[off:off + ln])


def spans(r):
    tbl, w_end, r_len = struct.unpack_from("<III", r, 0x18)
    n = r[tbl]
    offs = list(struct.unpack_from("<%dH" % n, r, tbl + 1))
    st = [tbl + o for o in offs] + [w_end]
    return tbl, w_end, r_len, n, offs, [(st[i], st[i + 1]) for i in range(n)]


r = rec(SLOT)
t, we, rl, n, offs, sp = spans(r)

target = None
for s, e in sp:
    if struct.unpack_from("<I", r, s + 4)[0] == WID:
        target = (s, e)
assert target and target[1] - target[0] == 60, "找不到 0x6C68345E 或长度不是 60"
s, e = target
before = bytes(r[s:e])
print("改前:", before.hex(" "))
w = struct.unpack_from("<H", r, s + 38)[0]
h = struct.unpack_from("<H", r, s + 43)[0]
child = struct.unpack_from("<I", r, s + 56)[0]
print("解析: w=%d h=%d child=%#010x" % (w, h, child))
assert (w, h) == (0x0280, 0x01E0), "尺寸字段位置和预期不符，先别生成"
assert child == 0x8A6A3EEB

struct.pack_into("<H", r, s + 38, 0)
struct.pack_into("<H", r, s + 43, 0)
print("改后:", bytes(r[s:e]).hex(" "))

# 自检：只有这 4 个字节变了
after = bytes(r[s:e])
diff = [i for i in range(60) if before[i] != after[i]]
assert diff == [38, 39, 43, 44], diff
# 结构不动
t2, we2, rl2, n2, off2, sp2 = spans(r)
assert (t2, we2, rl2, n2, off2) == (t, we, rl, n, offs), "结构被破坏"

payload = struct.pack("<I", TAG_BASE | SLOT) + bytes(r)
print("payload %d B  tag=0x%08X  控件 %d 个  r_len=%d  w_end=%#x"
      % (len(payload), TAG_BASE | SLOT, n2, rl2, we2))
OUT.write_bytes(payload)
print("wrote", OUT)
