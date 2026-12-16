"""第四遍：找出真正引用页2/页3视图 id 的指令，并核对 Check 的真实调用数。只读。"""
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

for name, addr in (("thunk 0x845F0A", 0x845F0A), ("real body 0x183AF8", 0x183AF8),
                   ("0x844CA2", 0x844CA2), ("0x4FF92C ctor lvl", 0x4FF92C)):
    print("%-22s BL 调用点 %d 个 %s" % (name, cnt.get(addr, 0), ""))
print()

# 找出引用字面量的指令
IDS = {"page2 0xF7F44F5A": 0xF7F44F5A, "page3 0x6A5E4C4C": 0x6A5E4C4C}
for name, val in IDS.items():
    b = struct.pack("<I", val)
    lits = []
    i = d.find(b)
    while i >= 0:
        lits.append(i); i = d.find(b, i + 1)
    print("### %s 字面量位置: %s" % (name, [hex(x) for x in lits]))
    for lit in lits:
        # 在它前面 2 KB 内找 pc 相对 ldr
        refs = []
        start = max(TEXT_OFF, lit - 0x800)
        for ins in md.disasm(d[start:lit], start):
            if ins.mnemonic.startswith("ldr") and "[pc" in ins.op_str:
                try:
                    seg = ins.op_str.split("[pc, #")[1].split("]")[0]
                    if seg.endswith("!"):
                        seg = seg[:-1]
                    imm = int(seg, 0)
                except Exception:
                    continue
                base = (ins.address + 4) & ~3
                if base + imm == lit:
                    refs.append(ins.address)
        print("   lit=%#08x  被引用 %d 次: %s" % (lit, len(refs), [hex(r) for r in refs[:8]]))
    print()