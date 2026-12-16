"""在 vu2 里找 PAS_WaterLeveling 激活逻辑的「内联展开点」。

指纹：访问 this+0xC88 / this+0xC8C 的指令（str.w / ldr.w / strh 等，reg 任意）。
输出：按 0x400 聚类的点位、所属函数、周边反汇编。
只读。
"""
import struct
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB

VU2 = r"D:\fw203\level_histo\a7c-dualhud\fw\viewUnified2.so"
d = open(VU2, "rb").read()
T_OFF, T_LEN = 0x189D88, 0x6F8370
text = d[T_OFF:T_OFF + T_LEN]
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)

# 1) 找所有 BL/BLX 目标，作为「函数入口候选」
def blt(h1, h2, addr):
    if (h1 & 0xF800) != 0xF000 or (h2 & 0xE000) != 0xE000:
        return None
    s = (h1 >> 10) & 1
    i10 = h1 & 0x3FF
    j1 = (h2 >> 13) & 1
    j2 = (h2 >> 11) & 1
    i1 = 1 - (j1 ^ s); i2 = 1 - (j2 ^ s)
    imm = (s << 24) | (i1 << 23) | (i2 << 22) | (i10 << 12) | (((h2 & 0x7FF) if h2 & 0x1000 else (h2 & 0x3FE)) << 1)
    if s:
        imm -= 1 << 25
    return (addr + 4 + imm) & 0xFFFFFFFF


ent = set()
for i in range(0, len(text) - 4, 2):
    h1 = struct.unpack_from("<H", text, i)[0]
    if (h1 & 0xF800) != 0xF000:
        continue
    h2 = struct.unpack_from("<H", text, i + 2)[0]
    t = blt(h1, h2, T_OFF + i)
    if t is not None:
        ent.add(t)
ent = sorted(ent)


def owner(a):
    import bisect
    i = bisect.bisect_right(ent, a) - 1
    return ent[i] if i >= 0 else 0


# 2) 扫 imm12 = 0xC88 / 0xC8C 的 32 位 ldr/str（含 .w 形式）
HITS = []
for i in range(0, len(text) - 4, 2):
    h1, h2 = struct.unpack_from("<HH", text, i)
    a = T_OFF + i
    # F8C_/F8D_ = str/ldr (imm12) ; F88_/F89_ = strb/ldrb ; F8A_/F8B_ = strh/ldrh
    if h1 & 0xFFF0 in (0xF8C0, 0xF8D0, 0xF880, 0xF890, 0xF8A0, 0xF8B0):
        imm = h2 & 0xFFF
        if imm in (0xC88, 0xC8C):
            HITS.append((a, h1, h2, imm))

print("访问 +0xC88 / +0xC8C 的指令共 %d 条" % len(HITS))
groups = []
for h in HITS:
    a = h[0]
    if groups and a - groups[-1][-1][0] <= 0x400:
        groups[-1].append(h)
    else:
        groups.append([h])
print("聚类后 %d 组" % len(groups))
print()
for g in groups:
    lo, hi = g[0][0], g[-1][0]
    print("--- 组 %#x..%#x（%d 条） 所属=%#x ---" % (lo, hi, len(g), owner(lo)))
    for a, h1, h2, imm in g:
        for ins in md.disasm(d[a:a + 4], a):
            print("    %08x: %-8s %s      [imm=%#x]" % (a, ins.mnemonic, ins.op_str, imm))
    print()