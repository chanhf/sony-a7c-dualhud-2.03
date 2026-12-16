"""E3：水平仪页（槽 0x29）借「参与渲染」的母版 0x6C68345E 挂直方图。

背景（V12）：槽 0x29 的 60 B 控件里 +0x24 有两种值：
  00000000（B59/B58 借的 0xD1083927 属此类 → 实测不渲染）
  02800000（0x6C68345E / 0xD10A3927 / 0xD1093927 / 0xF70606CA，B58 实测会被渲染）

B59 曾把直方图挂到 0xD1083927（00000000）→ 不出现，可能是假阴性。
本载荷改为挂到 0x6C68345E（02800000，底部三要素参数栏的母版）。

单变量：母版 0x6C68345E 的 +56 元素 0x8A6A3EEB -> 0x70B9EA19（直方图）。
已知代价：底部三要素参数栏会消失（预期内，restore 即回）。
输出：out/slot29_e3.bin（tag 0x7E008029）
"""
import struct
import pathlib

ROOT = pathlib.Path(r"D:\fw203\level_histo\a7c-dualhud")
UXC = ROOT / "fw" / "viewStlrec.uxc"
OUT = ROOT / "out" / "slot29_e3.bin"

SLOT = 0x29
TAG_BASE = 0x7E008000
TARGET_MASTER = 0x6C68345E
OLD_ELEM, NEW_ELEM = 0x8A6A3EEB, 0x70B9EA19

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

assert TARGET_MASTER in masters, "母版 0x6C68345E 不存在"
pos = masters[TARGET_MASTER]
cur = struct.unpack_from("<I", r, pos + 56)[0]
assert cur == OLD_ELEM, "当前元素不符：%#010x" % cur
flag = struct.unpack_from("<I", r, pos + 0x24)[0]
print("母版 %#010x @%#x  +0x24=%#010x  元素 %#010x -> %#010x"
      % (TARGET_MASTER, pos, flag, cur, NEW_ELEM))
assert flag == 0x02800000, "+0x24 不是 02800000（借错母版？）"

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
