"""双显第三步：把水平仪元素换成另一个 level 元素 0x4D3782C6，试是否能拿到实时姿态。

背景：
  S01  同屏成功（hist 在 0xD1073927，level 0x94C9CEA8 在 0x99AD7B65）
  B56  对调母版后仍同屏、水平仪仍静态 → 母版位置不是活/静的原因

水平仪页 0x29 同时挂两个 level 元素：
    master 0xD1073927 -> 0x94C9CEA8
    master 0x99AD7B65 -> 0x4D3782C6
假设 0x94C9CEA8 是静态图标/框，0x4D3782C6 才是带实时姿态的那个。

本载荷以 B56 的 dualswap 为底（hist 在 0x99AD7B65，level 在 0xD1073927），
只把 0xD1073927 的元素 0x94C9CEA8 -> 0x4D3782C6。原地 4 字节，单变量。

输出：out/slot2a_dual_lv2.bin（tag 0x7E00802A）
"""
import struct
import pathlib

ROOT = pathlib.Path(r"D:\fw203\level_histo\a7c-dualhud")
UXC = ROOT / "fw" / "viewStlrec.uxc"
OUT = ROOT / "out" / "slot2a_dual_lv2.bin"

SLOT = 0x2A
TAG_BASE = 0x7E008000
M_LEVEL = 0xD1073927
M_HIST = 0x99AD7B65
HIST = 0x70B9EA19
LV1, LV2 = 0x94C9CEA8, 0x4D3782C6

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

pl, ph = masters[M_LEVEL], masters[M_HIST]
# 底稿是原厂 uxc：0xD1073927 原本挂直方图，0x99AD7B65 原本挂 0xED8B542C
assert struct.unpack_from("<I", r, pl + 56)[0] == HIST
assert struct.unpack_from("<I", r, ph + 56)[0] == 0xED8B542C

for wid, p in masters.items():
    if p != pl:
        assert struct.unpack_from("<I", r, p + 56)[0] != LV2, "LV2 已被 %#010x 认领" % wid

struct.pack_into("<I", r, pl + 56, LV2)    # level 槽 -> 另一个 level 元素
struct.pack_into("<I", r, ph + 56, HIST)   # 另一槽 -> 直方图
print("master %#010x -> %#010x（另一 level 元素）" % (M_LEVEL, LV2))
print("master %#010x -> %#010x（直方图）" % (M_HIST, HIST))

diff = sorted(i for i in range(len(r)) if r[i] != orig[i])
exp = sorted([pl + 56 + k for k in range(4)] + [ph + 56 + k for k in range(4)])
assert diff == exp, (diff, exp)
print("仅改动记录内字节:", diff)

assert struct.unpack_from("<III", r, 0x18) == (tbl, w_end, rl)
assert list(struct.unpack_from("<%dH" % n, r, tbl + 1)) == offs
assert bytes(r[w_end:]) == bytes(orig[w_end:]), "尾部被破坏"
print("结构自检通过：n=%d w_end=%#x r_len=%d 尾部逐字节不变" % (n, w_end, rl))

payload = struct.pack("<I", TAG_BASE | SLOT) + bytes(r)
OUT.write_bytes(payload)
print("payload %d B  tag=0x%08X -> %s" % (len(payload), TAG_BASE | SLOT, OUT))
