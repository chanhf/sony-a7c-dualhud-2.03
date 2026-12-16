"""排除干扰项的干净重测：水平仪页(0x29) + 直方图挂到"尾部名单内"的空闲母版。

A-07：B54/B59 所用母版都不在该页尾部子记录名单里，是未排除的干扰项。
本次选 0xD10C3927：
  * 在 0x29 尾部名单内（尾长 17）
  * w=0
  * 元素 0x5B418C5B 在 0x29 与 0x2a 完全相同（第 2 页只显示直方图 -> 该元素不可见）
水平仪主体 0x94C9CEA8 与 0x4D3782C6 全部保留原位。

只改 4 字节。若直方图出现 -> 活体双显；若仍不出现 -> 门控结论在排除干扰后成立。

输出：out/slot29_addhist2.bin（tag 0x7E008029）
"""
import struct
import pathlib

ROOT = pathlib.Path(r"D:\fw203\level_histo\a7c-dualhud")
UXC = ROOT / "fw" / "viewStlrec.uxc"
OUT = ROOT / "out" / "slot29_addhist2.bin"

SLOT = 0x29
TAG_BASE = 0x7E008000
M_ADD = 0xD10C3927
OLD_ELEM = 0x5B418C5B
HIST = 0x70B9EA19
KEEP = {0xD1073927: 0x94C9CEA8, 0x99AD7B65: 0x4D3782C6}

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

# 尾部名单校验：本次的关键前提
k = r[w_end]
toffs = list(struct.unpack_from("<%dH" % k, r, w_end + 1))
tst = [w_end + o for o in toffs] + [rl]
tail_ids = [struct.unpack_from("<I", r, tst[i])[0] for i in range(k)]
assert M_ADD in tail_ids, "借用母版不在尾部名单内，失去本次实验意义"
print("母版 %#010x 在尾部名单内 (k=%d)" % (M_ADD, k))

p = masters[M_ADD]
assert struct.unpack_from("<I", r, p + 56)[0] == OLD_ELEM
for wid, q in masters.items():
    assert struct.unpack_from("<I", r, q + 56)[0] != HIST, "直方图已被 %#010x 认领" % wid

struct.pack_into("<I", r, p + 56, HIST)
print("master %#010x : %#010x -> %#010x（直方图）" % (M_ADD, OLD_ELEM, HIST))

for wid, elem in KEEP.items():
    got = struct.unpack_from("<I", r, masters[wid] + 56)[0]
    assert got == elem, "水平仪元素被改动"
print("水平仪 0x94C9CEA8 与 0x4D3782C6 均保持原位")

diff = sorted(i for i in range(len(r)) if r[i] != orig[i])
exp = sorted(p + 56 + q for q in range(4))
assert diff == exp, (diff, exp)
print("仅改动记录内字节:", diff, "(记录内偏移 %d)" % (p + 56))

assert struct.unpack_from("<III", r, 0x18) == (tbl, w_end, rl)
assert list(struct.unpack_from("<%dH" % n, r, tbl + 1)) == offs
assert bytes(r[w_end:]) == bytes(orig[w_end:]), "尾部被破坏"
print("结构自检通过：n=%d w_end=%#x r_len=%d 尾部逐字节不变" % (n, w_end, rl))

payload = struct.pack("<I", TAG_BASE | SLOT) + bytes(r)
OUT.write_bytes(payload)
print("payload %d B  tag=0x%08X -> %s" % (len(payload), TAG_BASE | SLOT, OUT))
