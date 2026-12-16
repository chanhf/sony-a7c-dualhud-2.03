"""双显第二步：把直方图与水平仪的母版对调。

S01 已达成同屏，但水平仪只有静态符号、不随倾斜变化。
观察：在水平仪页 0x29 里，真水平仪 0x94C9CEA8 挂在 master 0xD1073927，
      而 master 0x99AD7B65 挂的是另一个 level 元素 0x4D3782C6。
S01 把水平仪放到了 0x99AD7B65（原本放"另一个"的位置）→ 只出静态符号。
假设：**母版位置决定"活/静"**，0xD1073927 才是带实时姿态的那个槽。

本载荷 = 在 S01 基础上把两个元素对调：
    master 0xD1073927 : 0x70B9EA19(直方图) -> 0x94C9CEA8(水平仪)
    master 0x99AD7B65 : 0xED8B542C(原)     -> 0x70B9EA19(直方图)
净效果相对 S01 只是"两个元素互换母版"，其余字节全不动。

输出：out/slot2a_dual_swap.bin（tag 0x7E00802A）
"""
import struct
import pathlib

ROOT = pathlib.Path(r"D:\fw203\level_histo\a7c-dualhud")
UXC = ROOT / "fw" / "viewStlrec.uxc"
OUT = ROOT / "out" / "slot2a_dual_swap.bin"

SLOT = 0x2A
TAG_BASE = 0x7E008000
M_HIST_SLOT = 0xD1073927      # 原挂直方图
M_LEVEL_SLOT = 0x99AD7B65     # 原挂 0xED8B542C
HIST = 0x70B9EA19
LEVEL = 0x94C9CEA8
ORIG_A, ORIG_B = 0x70B9EA19, 0xED8B542C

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

pa, pb = masters[M_HIST_SLOT], masters[M_LEVEL_SLOT]
assert struct.unpack_from("<I", r, pa + 56)[0] == ORIG_A
assert struct.unpack_from("<I", r, pb + 56)[0] == ORIG_B

# 目标元素不得被第三个 master 认领
for wid, p in masters.items():
    if p not in (pa, pb):
        e = struct.unpack_from("<I", r, p + 56)[0]
        assert e not in (HIST, LEVEL), "元素 %#010x 已被 %#010x 认领" % (e, wid)

struct.pack_into("<I", r, pa + 56, LEVEL)   # 活槽 -> 水平仪
struct.pack_into("<I", r, pb + 56, HIST)    # 另一槽 -> 直方图
print("master %#010x -> %#010x（水平仪）" % (M_HIST_SLOT, LEVEL))
print("master %#010x -> %#010x（直方图）" % (M_LEVEL_SLOT, HIST))

diff = [i for i in range(len(r)) if r[i] != orig[i]]
exp = sorted([pa + 56 + k for k in range(4)] + [pb + 56 + k for k in range(4)])
assert sorted(diff) == exp, (diff, exp)
print("仅改动记录内字节:", diff)

t2, we2, rl2 = struct.unpack_from("<III", r, 0x18)
assert (t2, we2, rl2) == (tbl, w_end, rl)
assert list(struct.unpack_from("<%dH" % n, r, tbl + 1)) == offs
assert bytes(r[we2:]) == bytes(orig[we2:]), "尾部被破坏"
print("结构自检通过：n=%d w_end=%#x r_len=%d 尾部逐字节不变" % (n, we2, rl2))

payload = struct.pack("<I", TAG_BASE | SLOT) + bytes(r)
OUT.write_bytes(payload)
print("payload %d B  tag=0x%08X -> %s" % (len(payload), TAG_BASE | SLOT, OUT))
