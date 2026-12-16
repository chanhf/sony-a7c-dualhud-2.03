"""双显第一步：第 2 页（0x2a）同时挂直方图与水平仪。

依据 B55（单变量双向确认）：
  * 0x70B9EA19 = 直方图元素
  * 0x94C9CEA8 = 水平仪元素
  * 直方图页的页面类**能**渲染水平仪元素（B55 实测画出来了，只是没有姿态数据）

本载荷保持 0xD1073927 -> 0x70B9EA19（直方图不动），
只把 master 0x99AD7B65 的元素 0xED8B542C -> 0x94C9CEA8（水平仪）。
选 0x99AD7B65：它在 0x2a 里 w=0，且 0xED8B542C 在第 1 页也存在、
在第 2 页无可见贡献，替换代价最小。

单变量、原地 4 字节；长度/控件数/偏移表/尾部/几何全不变。
输出：out/slot2a_dual.bin（tag 0x7E00802A）
"""
import struct
import pathlib

ROOT = pathlib.Path(r"D:\fw203\level_histo\a7c-dualhud")
UXC = ROOT / "fw" / "viewStlrec.uxc"
OUT = ROOT / "out" / "slot2a_dual.bin"

SLOT = 0x2A
TAG_BASE = 0x7E008000
KEEP_MASTER, KEEP_ELEM = 0xD1073927, 0x70B9EA19   # 直方图，保持不动
TARGET_MASTER = 0x99AD7B65
OLD_ELEM, NEW_ELEM = 0xED8B542C, 0x94C9CEA8       # 换成水平仪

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
        wid = struct.unpack_from("<I", r, st[i] + 4)[0]
        masters[wid] = st[i]

assert KEEP_MASTER in masters and TARGET_MASTER in masters
keep_pos = masters[KEEP_MASTER]
assert struct.unpack_from("<I", r, keep_pos + 56)[0] == KEEP_ELEM, "直方图母版被改过？"
pos = masters[TARGET_MASTER]
cur = struct.unpack_from("<I", r, pos + 56)[0]
print("保持 master %#010x -> %#010x（直方图）" % (KEEP_MASTER, KEEP_ELEM))
print("修改 master %#010x @%#x  %#010x -> %#010x（水平仪）" % (TARGET_MASTER, pos, cur, NEW_ELEM))
assert cur == OLD_ELEM, "当前元素不符：%#010x" % cur

# 不得造成同一元素被两个 master 认领
for wid, p in masters.items():
    if wid != TARGET_MASTER:
        assert struct.unpack_from("<I", r, p + 56)[0] != NEW_ELEM, \
            "元素 %#010x 已被 master %#010x 认领" % (NEW_ELEM, wid)

struct.pack_into("<I", r, pos + 56, NEW_ELEM)

diff = [i for i in range(len(r)) if r[i] != orig[i]]
assert diff == [pos + 56, pos + 57, pos + 58, pos + 59], diff
print("仅改动记录内字节:", diff)

t2, we2, rl2 = struct.unpack_from("<III", r, 0x18)
assert (t2, we2, rl2, r[tbl], list(struct.unpack_from("<%dH" % n, r, tbl + 1))) == (tbl, w_end, rl, n, offs)
assert bytes(r[we2:]) == bytes(orig[we2:]), "尾部被破坏"
print("结构自检通过：n=%d w_end=%#x r_len=%d 尾部逐字节不变" % (n, we2, rl2))

payload = struct.pack("<I", TAG_BASE | SLOT) + bytes(r)
OUT.write_bytes(payload)
print("payload %d B  tag=0x%08X -> %s" % (len(payload), TAG_BASE | SLOT, OUT))
