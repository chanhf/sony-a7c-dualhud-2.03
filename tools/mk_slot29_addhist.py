"""上游形状：以水平仪页(0x29)为底，把直方图"加"上去，水平仪保持不动。

与 B54 的区别：B54 改的是 0xD1073927（它挂着水平仪主体），等于把水平仪顶掉了；
本次改 0xD1083927 —— 该母版在 0x29 页 w=0、元素 0xD3911EB8，属空闲候选，
水平仪主体 0x94C9CEA8 与 0x4D3782C6 全部保留。

水平仪在本页 mode=4 下天然有姿态数据，若直方图能出现，即为真正的活体双显。
若直方图不出现，则证明 A7C 也存在上游 Gate1 那道 mode 门控。

只改 4 字节（母版 0xD1083927 的 child），不追加控件、不动结构。

输出：out/slot29_addhist.bin（tag 0x7E008029）
"""
import struct
import pathlib

ROOT = pathlib.Path(r"D:\fw203\level_histo\a7c-dualhud")
UXC = ROOT / "fw" / "viewStlrec.uxc"
OUT = ROOT / "out" / "slot29_addhist.bin"

SLOT = 0x29
TAG_BASE = 0x7E008000
M_ADD = 0xD1083927          # 借用母版（本页 w=0）
HIST = 0x70B9EA19
LV1, LV2 = 0x94C9CEA8, 0x4D3782C6   # 必须保持原样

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

p = masters[M_ADD]
old = struct.unpack_from("<I", r, p + 56)[0]
assert old == 0xD3911EB8, "借用母版元素与预期不符: %#010x" % old
# 直方图与两个 level 元素都不得被别的母版占用
for elem in (HIST,):
    for wid, q in masters.items():
        assert struct.unpack_from("<I", r, q + 56)[0] != elem, \
            "%#010x 已被 %#010x 认领" % (elem, wid)

struct.pack_into("<I", r, p + 56, HIST)
print("master %#010x : %#010x -> %#010x（直方图）" % (M_ADD, old, HIST))

# 水平仪两个元素必须仍在原位
keep = {0xD1073927: LV1, 0x99AD7B65: LV2}
for wid, elem in keep.items():
    got = struct.unpack_from("<I", r, masters[wid] + 56)[0]
    assert got == elem, "水平仪元素被改动: %#010x != %#010x" % (got, elem)
print("水平仪主体 %#010x 与 %#010x 均保持原位" % (LV1, LV2))

diff = sorted(i for i in range(len(r)) if r[i] != orig[i])
exp = sorted(p + 56 + k for k in range(4))
assert diff == exp, (diff, exp)
print("仅改动记录内字节:", diff, " (记录内偏移 %d)" % (p + 56))

assert struct.unpack_from("<III", r, 0x18) == (tbl, w_end, rl)
assert list(struct.unpack_from("<%dH" % n, r, tbl + 1)) == offs
assert bytes(r[w_end:]) == bytes(orig[w_end:]), "尾部被破坏"
print("结构自检通过：n=%d w_end=%#x r_len=%d 尾部逐字节不变" % (n, w_end, rl))

payload = struct.pack("<I", TAG_BASE | SLOT) + bytes(r)
OUT.write_bytes(payload)
print("payload %d B  tag=0x%08X -> %s" % (len(payload), TAG_BASE | SLOT, OUT))
