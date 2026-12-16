"""E1 判决实验：把页 2（槽 0x2a）里**直方图那个母版**的元素换成水平仪。

与 S01 的区别只有一处：
  S01 改的是 master 0x99AD7B65 的元素（0xED8B542C -> 0x94C9CEA8），直方图母版不动；
  E1  改的是 master 0xD1073927 的元素（0x70B9EA19 -> 0x94C9CEA8），公共元素不动。

目的：验证「直方图视图（槽 0x2a 语境）能否驱动水平仪控件」。
  * 动  -> 视图能驱，只是槽位被直方图占了；后面可想办法给水平仪找一个能被驱的槽位
  * 不动 -> 驱动严格绑定「视图 + 槽位」，纯数据层无解

单变量、原地 4 字节；长度/控件数/偏移表/尾部/几何全不变。
输出：out/slot2a_e1.bin（tag 0x7E00802A）
"""
import struct
import pathlib

ROOT = pathlib.Path(r"D:\fw203\level_histo\a7c-dualhud")
UXC = ROOT / "fw" / "viewStlrec.uxc"
OUT = ROOT / "out" / "slot2a_e1.bin"

SLOT = 0x2A
TAG_BASE = 0x7E008000
TARGET_MASTER = 0xD1073927          # 直方图母版
OLD_ELEM, NEW_ELEM = 0x70B9EA19, 0x94C9CEA8
OTHER_MASTER = 0x99AD7B65           # 公共元素，保持不动
KEEP_ELEM = 0xED8B542C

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

assert TARGET_MASTER in masters and OTHER_MASTER in masters
pos = masters[TARGET_MASTER]
cur = struct.unpack_from("<I", r, pos + 56)[0]
assert cur == OLD_ELEM, "当前元素不符：%#010x" % cur
kpos = masters[OTHER_MASTER]
assert struct.unpack_from("<I", r, kpos + 56)[0] == KEEP_ELEM, "公共母版被改过？"
print("修改 master %#010x @%#x  %#010x -> %#010x（水平仪）" % (TARGET_MASTER, pos, cur, NEW_ELEM))
print("保持 master %#010x -> %#010x（公共）" % (OTHER_MASTER, KEEP_ELEM))

for wid, p in masters.items():
    if wid != TARGET_MASTER:
        assert struct.unpack_from("<I", r, p + 56)[0] != NEW_ELEM, \
            "元素 %#010x 已被 master %#010x 认领" % (NEW_ELEM, wid)

struct.pack_into("<I", r, pos + 56, NEW_ELEM)

diff = [i for i in range(len(r)) if r[i] != orig[i]]
assert diff == [pos + 56, pos + 57, pos + 58, pos + 59], diff
print("仅改动记录内字节:", diff)

assert bytes(r[w_end:]) == bytes(orig[w_end:]), "尾部被破坏"
print("结构自检通过：n=%d w_end=%#x r_len=%d 尾部逐字节不变" % (n, w_end, rl))

payload = struct.pack("<I", TAG_BASE | SLOT) + bytes(r)
OUT.write_bytes(payload)
print("payload %d B  tag=0x%08X -> %s" % (len(payload), TAG_BASE | SLOT, OUT))
