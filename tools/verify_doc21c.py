"""第三遍：确认 Check_PAS_WaterLeveling 入口与真实调用分布。只读。"""
import struct, collections
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_LITTLE_ENDIAN

VU2 = r"D:\fw203\level_histo\a7c-dualhud\fw\viewUnified2.so"
d = open(VU2, "rb").read()
TEXT_OFF, TEXT_LEN = 0x189D88, 0x6F8370
text = d[TEXT_OFF:TEXT_OFF+TEXT_LEN]
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN)


def bl_target(hw1, hw2, addr):
    if (hw1 & 0xF800) != 0xF000 or (hw2 & 0xE000) != 0xE000:
        return None
    s = (hw1 >> 10) & 1; imm10 = hw1 & 0x3FF
    j1 = (hw2 >> 13) & 1; j2 = (hw2 >> 11) & 1
    i1 = 1 - (j1 ^ s); i2 = 1 - (j2 ^ s)
    if hw2 & 0x1000:
        imm = (s << 24) | (i1 << 23) | (i2 << 22) | (imm10 << 12) | ((hw2 & 0x7FF) << 1)
    else:
        imm = (s << 24) | (i1 << 23) | (i2 << 22) | (imm10 << 12) | ((hw2 & 0x3FE) << 1)
    if s:
        imm -= 1 << 25
    return (addr + 4 + imm) & 0xFFFFFFFF


cnt = collections.Counter()
for off in range(0, len(text) - 4, 2):
    hw1 = struct.unpack_from("<H", text, off)[0]
    if (hw1 & 0xF800) != 0xF000:
        continue
    hw2 = struct.unpack_from("<H", text, off + 2)[0]
    t = bl_target(hw1, hw2, TEXT_OFF + off)
    if t is not None:
        cnt[t] += 1

print("=== 0x840000-0x850000 区间内被 BL 命中的入口（按次数）===")
for addr, c in sorted(cnt.items()):
    if 0x840000 <= addr < 0x850000:
        print("   %#08x  x%d" % (addr, c))

print()
print("=== 0x845F0A 附近代码 ===")
off = 0x845F00 - TEXT_OFF
for ins in md.disasm(d[0x845F00:0x845F60], 0x845F00):
    print("   %08x: %-8s %s" % (ins.address, ins.mnemonic, ins.op_str))

print()
print("=== 谁调用 0x8642BE 所在的 PAS_WaterLeveling 区段（0x864000-0x864400 命中）===")
for addr, c in sorted(cnt.items()):
    if 0x864000 <= addr < 0x864400:
        print("   %#08x  x%d" % (addr, c))

print()
print("=== 对 0x845xxx 全段的 BL 命中总数 ===")
print("   ", sum(c for a, c in cnt.items() if 0x845000 <= a < 0x846000))