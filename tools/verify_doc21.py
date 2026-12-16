"""离线核验 docs/21（A 路线 tag 表说明）的关键论断 —— 第二版。

只读。基于本机 fw/viewUnified2.so（SHA 236532D4…）。
1) 半字扫描解码全部 Thumb BL/BLX，统计 9 个目标函数的调用点；
2) 反汇编 5 处引用页2/页3 视图 id 的关键代码块。
"""
import struct
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_LITTLE_ENDIAN

VU2 = r"D:\fw203\level_histo\a7c-dualhud\fw\viewUnified2.so"
d = open(VU2, "rb").read()
TEXT_OFF, TEXT_LEN = 0x189D88, 0x6F8370
text = d[TEXT_OFF:TEXT_OFF+TEXT_LEN]

TARGETS = {
    "Check_PAS_WaterLeveling 0x845F0A": 0x845F0A,
    "act 0x844CA2": 0x844CA2,
    "act 0x844D4C": 0x844D4C,
    "act 0x844B7C": 0x844B7C,
    "subscribe 0x49AD40": 0x49AD40,
    "unsub 0x49AD6C": 0x49AD6C,
    "ctor lvl 0x4FF92C": 0x4FF92C,
    "ctor hist 0x4FF830": 0x4FF830,
    "ctor lvmatch 0x4FED80": 0x4FED80,
}
rev = {v: k for k, v in TARGETS.items()}
hits = {k: [] for k in TARGETS}


def bl_target(hw1, hw2, addr):
    """Thumb BL/BLX imm 目标。hw1: F000-F7FF 形式; 返回 (target, is_blx) 或 None。"""
    if (hw1 & 0xF800) != 0xF000:
        return None
    if (hw2 & 0xE000) != 0xE000:
        return None
    is_blx = (hw2 & 0x1800) == 0x0000 if (hw2 & 0x1000) == 0 else False
    # BL:  hw2 = 11 J1 1 J2 imm11   (bit12 == 1)
    # BLX: hw2 = 11 J1 0 J2 imm10 H (bit12 == 0)
    s = (hw1 >> 10) & 1
    imm10 = hw1 & 0x3FF
    j1 = (hw2 >> 13) & 1
    j2 = (hw2 >> 11) & 1
    i1 = 1 - (j1 ^ s)
    i2 = 1 - (j2 ^ s)
    if hw2 & 0x1000:          # BL
        imm11 = hw2 & 0x7FF
        imm = (s << 24) | (i1 << 23) | (i2 << 22) | (imm10 << 12) | (imm11 << 1)
    else:                      # BLX
        imm10h = hw2 & 0x3FE
        imm = (s << 24) | (i1 << 23) | (i2 << 22) | (imm10 << 12) | (imm10h << 1)
    if s:
        imm -= 1 << 25
    return (addr + 4 + imm) & 0xFFFFFFFF, (hw2 & 0x1000) == 0


n = 0
for off in range(0, len(text) - 4, 2):
    hw1 = struct.unpack_from("<H", text, off)[0]
    if (hw1 & 0xF800) != 0xF000:
        continue
    hw2 = struct.unpack_from("<H", text, off + 2)[0]
    r = bl_target(hw1, hw2, TEXT_OFF + off)
    if not r:
        continue
    t, _ = r
    if t in rev:
        hits[rev[t]].append(TEXT_OFF + off)
    n += 1

print("扫描到的 BL/BLX 总数: %d" % n)
print()
for k, v in hits.items():
    print("%-34s %3d sites" % (k, len(v)))
    for a in v[:24]:
        print("      %#08x" % a)

md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN)


def show(addr, ln, title):
    print()
    print("=== %s  (%#x, %d B) ===" % (title, addr, ln))
    off = addr - TEXT_OFF
    for ins in md.disasm(text[off:off+ln], addr):
        print("  %08x: %-8s %s" % (ins.address, ins.mnemonic, ins.op_str))


show(0x248F60, 0x50, "引用 F7F44F5A 处 #1")
show(0x2499E0, 0x50, "引用 6A5E4C4C 处 #1")
show(0x24EFA0, 0x60, "引用两 id 处 #2")
show(0x24F550, 0x70, "ViewStlrecToInstance 0x24F560")
show(0x27EC30, 0x40, "引用两 id 处 #3")
show(0x28A2D0, 0x40, "引用两 id 处 #4")