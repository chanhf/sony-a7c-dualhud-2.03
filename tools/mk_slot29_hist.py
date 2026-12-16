"""水平仪页（0x29）镜像实验：把 master 0xD1073927 挂的元素从水平仪换成直方图元素。

与 B51 完全镜像：
  B51  ：0x2a（直方图页）master 0xD1073927 的元素 0x70B9EA19 -> 0x94C9CEA8（水平仪）
  本实验：0x29（水平仪页）master 0xD1073927 的元素 0x94C9CEA8 -> 0x70B9EA19（直方图）

只改 4 字节，其他一律不动。目的：回答"水平仪页能不能渲染直方图"。
  * 若能 -> 双显可行，只要把两个元素同时挂上（下一步：用另一个空闲 master 再挂一个）
  * 若不能 -> 页面类互斥确认，必须回到页面类/路由层

输出：out/slot29_hist.bin（tag 0x7E008029）
"""
import struct
import pathlib

ROOT = pathlib.Path(r"D:\fw203\level_histo\a7c-dualhud")
UXC = ROOT / "fw" / "viewStlrec.uxc"
OUT = ROOT / "out" / "slot29_hist.bin"

SLOT = 0x29
TAG_BASE = 0x7E008000
MASTER = 0xD1073927
OLD_ELEM = 0x94C9CEA8
NEW_ELEM = 0x70B9EA19

u = UXC.read_bytes()
cnt = u[0x0C]
base = 0x10 + cnt * 2 + 6
val = struct.unpack_from("<H", u, 0x10 + SLOT * 2)[0]
off = base + val * 4
r_len = struct.unpack_from("<I", u, off + 0x20)[0]
orig = bytearray(u[off:off + r_len])
r = bytearray(orig)

tbl, w_end, rl = struct.unpack_from("<III", r, 0x18)
n = r[tbl]
offs = list(struct.unpack_from("<%dH" % n, r, tbl + 1))
st = [tbl + o for o in offs] + [w_end]

pos = None
for i in range(n):
    if struct.unpack_from("<I", r, st[i] + 4)[0] == MASTER:
        assert st[i + 1] - st[i] == 60
        pos = st[i]
assert pos is not None, "找不到 master"
cur = struct.unpack_from("<I", r, pos + 56)[0]
print("master %#010x @%#x  元素 %#010x -> %#010x" % (MASTER, pos, cur, NEW_ELEM))
assert cur == OLD_ELEM, "当前元素不符：%#010x" % cur

struct.pack_into("<I", r, pos + 56, NEW_ELEM)

diff = [i for i in range(len(r)) if r[i] != orig[i]]
assert diff == [pos + 56, pos + 57, pos + 58, pos + 59], diff
print("仅改动记录内字节:", diff)

t2, we2, rl2 = struct.unpack_from("<III", r, 0x18)
assert (t2, we2, rl2, r[0x18 + 0] if False else n) == (tbl, w_end, rl, n)
assert bytes(r[we2:]) == bytes(orig[we2:]), "尾部被破坏"
# 不得造成同一元素在本页重复引用
dup = []
for i in range(n):
    if struct.unpack_from("<I", r, st[i] + 4)[0] != MASTER and st[i + 1] - st[i] == 60:
        if struct.unpack_from("<I", r, st[i] + 56)[0] == NEW_ELEM:
            dup.append(hex(struct.unpack_from("<I", r, st[i] + 4)[0]))
print("本页还有谁挂着目标元素:", dup or "无")

payload = struct.pack("<I", TAG_BASE | SLOT) + bytes(r)
OUT.write_bytes(payload)
print("payload %d B  tag=0x%08X -> %s" % (len(payload), TAG_BASE | SLOT, OUT))
