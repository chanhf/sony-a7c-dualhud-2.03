"""直方图页（0x2a）：把 master 0xD1073927 挂的元素 id 从 0x70B9EA19 改成 0x94C9CEA8。

依据（复核后的结论）：
  * 记录里 60 B 的 master（class 0x169a28b3）末尾 4 B 是**元素 id**，该 id 在本页控件表里
    找不到对应控件，但在 viewUnified2.so 的 id 注册表里存在（0x1aea20–0x1aeafc 一带）。
  * 水平仪页 0x29 与直方图页 0x2a 用**同一批 master**，只是挂的元素不同：
        master 0xD1073927 : 0x29 -> 0x94C9CEA8   0x2a -> 0x70B9EA19
        master 0x99AD7B65 : 0x29 -> 0x4D3782C6   0x2a -> 0xED8B542C
    这两组是各页独有的元素 id（另一页完全不引用）。
  * 所以「水平仪画在哪」很可能就由这两个元素 id 决定；本载荷做**单变量、原地 4 字节**实验，
    长度/控件数/偏移表/尾部全部不变，也不产生重复引用。

输出：out/slot2a_elem.bin（tag 0x7E00802A）
"""
import struct
import pathlib

ROOT = pathlib.Path(r"D:\fw203\level_histo\a7c-dualhud")
UXC = ROOT / "fw" / "viewStlrec.uxc"
OUT = ROOT / "out" / "slot2a_elem.bin"

SLOT = 0x2A
TAG_BASE = 0x7E008000
MASTER = 0xD1073927
OLD_ELEM = 0x70B9EA19
NEW_ELEM = 0x94C9CEA8

u = UXC.read_bytes()
cnt = u[0x0C]
base = 0x10 + cnt * 2 + 6
val = struct.unpack_from("<H", u, 0x10 + SLOT * 2)[0]
off = base + val * 4
r_len = struct.unpack_from("<I", u, off + 0x20)[0]
r = bytearray(u[off:off + r_len])

tbl, w_end, rl = struct.unpack_from("<III", r, 0x18)
n = r[tbl]
offs = list(struct.unpack_from("<%dH" % n, r, tbl + 1))
st = [tbl + o for o in offs] + [w_end]

pos = None
for i in range(n):
    assert st[i + 1] - st[i] == 60 or True
    if struct.unpack_from("<I", r, st[i] + 4)[0] == MASTER:
        pos = st[i]
        assert st[i + 1] - st[i] == 60, "master 长度不是 60"
assert pos is not None, "找不到 master %#010x" % MASTER
cur = struct.unpack_from("<I", r, pos + 56)[0]
print("master %#010x @%#x  元素 %#010x -> %#010x" % (MASTER, pos, cur, NEW_ELEM))
assert cur == OLD_ELEM, "当前元素 id 与预期不符：%#010x" % cur

struct.pack_into("<I", r, pos + 56, NEW_ELEM)

# 自检：只有这 4 个字节变了
orig = bytearray(u[off:off + r_len])
diff = [i for i in range(len(r)) if r[i] != orig[i]]
assert diff == [pos + 56, pos + 57, pos + 58, pos + 59], diff
print("仅改动字节下标:", diff)

# 结构自检
t2, we2, rl2 = struct.unpack_from("<III", r, 0x18)
n2 = r[t2]
of2 = list(struct.unpack_from("<%dH" % n2, r, t2 + 1))
assert (t2, we2, rl2, n2, of2) == (tbl, w_end, rl, n, offs)
assert bytes(r[we2:]) == bytes(orig[we2:]), "尾部被破坏"
print("结构自检通过：n=%d w_end=%#x r_len=%d 尾部不变" % (n2, we2, rl2))

payload = struct.pack("<I", TAG_BASE | SLOT) + bytes(r)
OUT.write_bytes(payload)
print("payload %d B  tag=0x%08X -> %s" % (len(payload), TAG_BASE | SLOT, OUT))
