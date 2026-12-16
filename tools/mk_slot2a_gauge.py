"""生成“直方图页 + 水平仪容器”载荷：0x2a 记录，只把 60 B 的 0x6C68345E 控件换成 0x29 里那份。

依据（tools/widget_diff.py）：
  - 两条记录里 0x6C68345E 都是 60 B，唯一差别是中间两个 u16 与末尾 4 B 子 id：
      0x2a: 00 00 ... 00 00  child=0x064A2EF8   （矩形 0x0  → 折叠/隐藏）
      0x29: 80 02 ... E0 01  child=0x8A6A3EEB   （640×480   → 展开）
  - 两个 child id 在 0x2a 记录里都存在，所以这是一次自洽的、长度不变的替换。

输出：out/slot2a_gauge.bin（tag 0x7E00802A + 改过的记录）
"""
import struct
import pathlib

ROOT = pathlib.Path(r"D:\fw203\level_histo\a7c-dualhud")
UXC = ROOT / "fw" / "viewStlrec.uxc"
OUT = ROOT / "out" / "slot2a_gauge.bin"

GAUGE_WID = 0x6C68345E
SLOT_HIST = 0x2A
SLOT_LEVEL = 0x29

u = UXC.read_bytes()
cnt = u[0x0C]
base = 0x10 + cnt * 2 + 6


def slot_rec(slot):
    val = struct.unpack_from("<H", u, 0x10 + slot * 2)[0]
    off = base + val * 4
    ln = struct.unpack_from("<I", u, off + 0x20)[0]
    return bytearray(u[off:off + ln])


def widgets(rec):
    tbl, w_end, r_len = struct.unpack_from("<III", rec, 0x18)
    n = rec[tbl]
    offs = list(struct.unpack_from("<%dH" % n, rec, tbl + 1))
    starts = [tbl + o for o in offs] + [w_end]
    out = []
    for i in range(n):
        out.append((starts[i], starts[i + 1]))
    return tbl, w_end, r_len, n, offs, out


hist = slot_rec(SLOT_HIST)
level = slot_rec(SLOT_LEVEL)

tH, weH, rlH, nH, offsH, spansH = widgets(hist)
tL, weL, rlL, nL, offsL, spansL = widgets(level)
assert nH == 42 and nL == 40, (nH, nL)

target = None
for s, e in spansH:
    if struct.unpack_from("<I", hist, s + 4)[0] == GAUGE_WID:
        target = (s, e)
        assert e - s == 60, e - s
src = None
for s, e in spansL:
    if struct.unpack_from("<I", level, s + 4)[0] == GAUGE_WID:
        src = bytes(level[s:e])
        assert e - s == 60
assert target and src, "找不到 0x6C68345E"

s, e = target
before = bytes(hist[s:e])
hist[s:e] = src
print("原 0x2a 控件:", before.hex(" "))
print("换入 0x29 控件:", src.hex(" "))

# 自检：结构不变、只有该控件改了
t2, we2, rl2, n2, offs2, spans2 = widgets(hist)
assert (t2, we2, rl2, n2) == (tH, weH, rlH, nH), "结构被破坏"
assert offs2 == offsH
changed = sum(1 for (a, b) in zip(spansH, spans2) if bytes(hist[a[0]:a[1]]) != bytes(hist[b[0]:b[1]]))

TAG_BASE = 0x7E008000   # 现场记录的 tag 形如 0x7E00802A（不是 0x7E00002A）

payload = struct.pack("<I", TAG_BASE | SLOT_HIST) + bytes(hist)
print("payload %d B  tag=0x%08X  控件 %d 个  r_len=%d  w_end=0x%X" %
      (len(payload), TAG_BASE | SLOT_HIST, n2, rl2, we2))
OUT.write_bytes(payload)
print("wrote", OUT)
