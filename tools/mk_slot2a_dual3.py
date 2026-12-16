"""双显第四步：第 2 页同时挂三个元素 —— 直方图 + 水平仪主体 + 水平仪动态部分。

依据：
  B55  0x94C9CEA8 在第 2 页能渲染，但静态
  B57  0x4D3782C6 单独挂在第 2 页不渲染 → 推断它依附于 0x94C9CEA8
  水平仪页 0x29 把两者都挂上，所以是活的

以 S01 成功版 dual 为底（直方图在 0xD1073927，水平仪主体在 0x99AD7B65），
额外借第三个母版 0x6C68345E（w=0，原挂 0x064A2EF8）挂 0x4D3782C6。

相对 S01 只多改 4 个字节（母版 0x6C68345E 的 child）。

风险：0x064A2EF8 若是可见元素，它会消失。B48/B49 改该母版尺寸均无画面变化，
      故它是当前最安全的借用候选。

输出：out/slot2a_dual3.bin（tag 0x7E00802A）
"""
import struct
import pathlib

ROOT = pathlib.Path(r"D:\fw203\level_histo\a7c-dualhud")
UXC = ROOT / "fw" / "viewStlrec.uxc"
OUT = ROOT / "out" / "slot2a_dual3.bin"

SLOT = 0x2A
TAG_BASE = 0x7E008000
M_HIST, M_LV1, M_LV2 = 0xD1073927, 0x99AD7B65, 0x6C68345E
HIST, LV1, LV2 = 0x70B9EA19, 0x94C9CEA8, 0x4D3782C6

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

plan = {M_HIST: HIST, M_LV1: LV1, M_LV2: LV2}
touched = []
for wid, elem in plan.items():
    p = masters[wid]
    old = struct.unpack_from("<I", r, p + 56)[0]
    if old != elem:
        struct.pack_into("<I", r, p + 56, elem)
        touched += [p + 56 + k for k in range(4)]
    print("master %#010x : %#010x -> %#010x" % (wid, old, elem))

# 目标元素不得被其它母版重复认领
final = {}
for i in range(n):
    if st[i + 1] - st[i] == 60:
        final[struct.unpack_from("<I", r, st[i] + 4)[0]] = struct.unpack_from("<I", r, st[i] + 56)[0]
for elem in (HIST, LV1, LV2):
    owners = [k for k, v in final.items() if v == elem]
    assert len(owners) == 1, "%#010x 被多个母版认领: %s" % (elem, owners)
print("三个目标元素各有唯一母版，无重复认领")

diff = sorted(i for i in range(len(r)) if r[i] != orig[i])
assert diff == sorted(touched), (diff, touched)
print("相对原厂仅改动记录内字节:", diff)

assert struct.unpack_from("<III", r, 0x18) == (tbl, w_end, rl)
assert list(struct.unpack_from("<%dH" % n, r, tbl + 1)) == offs
assert bytes(r[w_end:]) == bytes(orig[w_end:]), "尾部被破坏"
print("结构自检通过：n=%d w_end=%#x r_len=%d 尾部逐字节不变" % (n, w_end, rl))

payload = struct.pack("<I", TAG_BASE | SLOT) + bytes(r)
OUT.write_bytes(payload)
print("payload %d B  tag=0x%08X -> %s" % (len(payload), TAG_BASE | SLOT, OUT))
