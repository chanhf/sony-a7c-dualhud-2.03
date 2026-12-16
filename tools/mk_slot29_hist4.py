"""镜像实验 4：水平仪页（0x29）保留水平仪，另用空槽挂直方图。

与 S01（slot2a_dual）严格对称：
  S01 = 0x2a 直方图页：#06 master 0xD1073927 保持直方图；#15 master 0x99AD7B65 由 0xED8B542C 换成水平仪
  本载荷 = 0x29 水平仪页：#06 master 0xD1073927 保持水平仪 0x94C9CEA8（活的）；
                        #15 master 0x99AD7B65 由 0x4D3782C6 换成直方图 0x70B9EA19

单变量、原地 4 字节；长度/控件数/偏移表/尾部/几何全不变。
输出：out/slot29_hist4.bin（tag 0x7E008029）
"""
import struct
import pathlib

ROOT = pathlib.Path(r"D:\fw203\level_histo\a7c-dualhud")
UXC = ROOT / "fw" / "viewStlrec.uxc"
OUT = ROOT / "out" / "slot29_hist4.bin"

SLOT = 0x29
TAG_BASE = 0x7E008000
KEEP_MASTER, KEEP_ELEM = 0xD1073927, 0x94C9CEA8   # 水平仪，不动
TARGET_MASTER = 0x99AD7B65
OLD_ELEM, NEW_ELEM = 0x4D3782C6, 0x70B9EA19       # 空槽 -> 直方图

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

assert KEEP_MASTER in masters and TARGET_MASTER in masters, "母版不在记录里"
keep_pos = masters[KEEP_MASTER]
assert struct.unpack_from("<I", r, keep_pos + 56)[0] == KEEP_ELEM, "水平仪母版被改过？"
pos = masters[TARGET_MASTER]
cur = struct.unpack_from("<I", r, pos + 56)[0]
print("保持 master %#010x @%#x -> %#010x（水平仪，活）" % (KEEP_MASTER, keep_pos, KEEP_ELEM))
print("修改 master %#010x @%#x  %#010x -> %#010x（直方图）" % (TARGET_MASTER, pos, cur, NEW_ELEM))
assert cur == OLD_ELEM, "当前元素不符：%#010x" % cur

for wid, p in masters.items():
    if wid != TARGET_MASTER:
        assert struct.unpack_from("<I", r, p + 56)[0] != NEW_ELEM, \
            "元素 %#010x 已被 master %#010x 认领" % (NEW_ELEM, wid)

struct.pack_into("<I", r, pos + 56, NEW_ELEM)

diff = [i for i in range(len(r)) if r[i] != orig[i]]
assert diff == [pos + 56, pos + 57, pos + 58, pos + 59], diff
print("仅改动记录内字节:", diff)

t2, we2, rl2 = struct.unpack_from("<III", r, 0x18)
assert (t2, we2, rl2, r[tbl], list(struct.unpack_from("<%dH" % n, r, tbl + 1))) == \
    (tbl, w_end, rl, n, offs)
assert bytes(r[we2:]) == bytes(orig[we2:]), "尾部被破坏"
print("结构自检通过：n=%d w_end=%#x r_len=%d 尾部逐字节不变" % (n, we2, rl2))

payload = struct.pack("<I", TAG_BASE | SLOT) + bytes(r)
OUT.write_bytes(payload)
print("payload %d B  tag=0x%08X -> %s" % (len(payload), TAG_BASE | SLOT, OUT))
