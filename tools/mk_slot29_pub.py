"""判别实验 5：水平仪页（0x29）的 #15 槽换成"公认会渲染"的公共元素 0xED8B542C。

目的：区分两种解释
  A) 水平仪视图根本不创建/不渲染 #15 槽   -> 公共元素也不会出现
  B) 槽能用，只是直方图元素在无数据时不画   -> 公共元素会出现

单变量、原地 4 字节；结构不变。
输出：out/slot29_pub.bin（tag 0x7E008029）
"""
import struct
import pathlib

ROOT = pathlib.Path(r"D:\fw203\level_histo\a7c-dualhud")
UXC = ROOT / "fw" / "viewStlrec.uxc"
OUT = ROOT / "out" / "slot29_pub.bin"

SLOT = 0x29
TAG_BASE = 0x7E008000
KEEP_MASTER, KEEP_ELEM = 0xD1073927, 0x94C9CEA8   # 水平仪，不动
TARGET_MASTER = 0x99AD7B65
OLD_ELEM, NEW_ELEM = 0x4D3782C6, 0xED8B542C       # 公共元素（第 1、2 页都渲染）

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

masters = {}
for i in range(n):
    if st[i + 1] - st[i] == 60:
        masters[struct.unpack_from("<I", r, st[i] + 4)[0]] = st[i]

assert KEEP_MASTER in masters and TARGET_MASTER in masters
assert struct.unpack_from("<I", r, masters[KEEP_MASTER] + 56)[0] == KEEP_ELEM
pos = masters[TARGET_MASTER]
cur = struct.unpack_from("<I", r, pos + 56)[0]
print("保持 master %#010x -> %#010x（水平仪）" % (KEEP_MASTER, KEEP_ELEM))
print("修改 master %#010x @%#x  %#010x -> %#010x（公共元素）" % (TARGET_MASTER, pos, cur, NEW_ELEM))
assert cur == OLD_ELEM

for wid, p in masters.items():
    if wid != TARGET_MASTER:
        assert struct.unpack_from("<I", r, p + 56)[0] != NEW_ELEM, \
            "元素 %#010x 已被 master %#010x 认领" % (NEW_ELEM, wid)

struct.pack_into("<I", r, pos + 56, NEW_ELEM)
diff = [i for i in range(len(r)) if r[i] != orig[i]]
assert diff == [pos + 56, pos + 57, pos + 58, pos + 59], diff
assert bytes(r[w_end:]) == bytes(orig[w_end:])
print("仅改动:", diff, " 结构自检通过 n=%d w_end=%#x r_len=%d" % (n, w_end, rl))

payload = struct.pack("<I", TAG_BASE | SLOT) + bytes(r)
OUT.write_bytes(payload)
print("payload %d B  tag=0x%08X -> %s" % (len(payload), TAG_BASE | SLOT, OUT))
