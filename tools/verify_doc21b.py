"""核验 Check_PAS_WaterLeveling 的调用是否走 PLT（第二遍）。只读。"""
import struct
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_LITTLE_ENDIAN

VU2 = r"D:\fw203\level_histo\a7c-dualhud\fw\viewUnified2.so"
d = open(VU2, "rb").read()
TEXT_OFF, TEXT_LEN = 0x189D88, 0x6F8370
PLT_OFF, PLT_LEN = 0x180D2C, 0x8000

TGT = 0x845F0A
for v in (TGT, TGT | 1):
    b = struct.pack("<I", v)
    offs = []
    i = d.find(b)
    while i >= 0:
        offs.append(i); i = d.find(b, i + 1)
    print("常量 %#010x 出现 %d 次: %s" % (v, len(offs), [hex(o) for o in offs[:20]]))

print()
print("=== .plt 头部 96 B ===")
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN)
for ins in md.disasm(d[PLT_OFF:PLT_OFF+96], PLT_OFF):
    print("  %08x: %-8s %s" % (ins.address, ins.mnemonic, ins.op_str))

print()
print("=== 抽样一个 PLT 桩（0x180D2C+0x24 起） ===")
for ins in md.disasm(d[PLT_OFF+0x24:PLT_OFF+0x40], PLT_OFF+0x24):
    print("  %08x: %-8s %s" % (ins.address, ins.mnemonic, ins.op_str))


def foff(vaddr):
    """vaddr -> 文件偏移。PT_LOAD2 段（vaddr>=0xAE52D0）需 -0x8000。"""
    if vaddr >= 0xAE52D0:
        return vaddr - 0x8000
    return vaddr


# 扫 .plt：找所有 ldr pc,[pc,#imm] 并算出 GOT 槽
got_map = {}
for ins in md.disasm(d[PLT_OFF:PLT_OFF+PLT_LEN], PLT_OFF):
    if ins.mnemonic == "ldr" and ins.op_str.startswith("pc,"):
        # 解析 [pc, #imm]
        try:
            immtxt = ins.op_str.split("#")[1].rstrip("]")
            imm = int(immtxt, 0)
        except Exception:
            continue
        base = (ins.address + 4) & ~3
        got = base + imm
        got_map[got] = ins.address

print()
print("PLT 桩数（ldr pc,[pc,#]）:", len(got_map))
hit = []
for got, stub in got_map.items():
    fo = foff(got)
    if 0 <= fo <= len(d) - 4:
        val = struct.unpack_from("<I", d, fo)[0]
        if val in (TGT, TGT | 1):
            hit.append((stub, got, val))
print("GOT 指向 %#x 的 PLT 桩: %d" % (TGT, len(hit)))
for s, g, v in hit:
    print("   stub=%#08x got=%#08x val=%#08x" % (s, g, v))

# 统计对 .plt 的 BL 数量（前 20 个样本）
import collections
cnt = collections.Counter()


def bl_target(hw1, hw2, addr):
    if (hw1 & 0xF800) != 0xF000 or (hw2 & 0xE000) != 0xE000:
        return None
    s = (hw1 >> 10) & 1; imm10 = hw1 & 0x3FF
    j1 = (hw2 >> 13) & 1; j2 = (hw2 >> 11) & 1
    i1 = 1 - (j1 ^ s); i2 = 1 - (j2 ^ s)
    if hw2 & 0x1000:
        imm11 = hw2 & 0x7FF
        imm = (s << 24) | (i1 << 23) | (i2 << 22) | (imm10 << 12) | (imm11 << 1)
    else:
        imm10h = hw2 & 0x3FE
        imm = (s << 24) | (i1 << 23) | (i2 << 22) | (imm10 << 12) | (imm10h << 1)
    if s:
        imm -= 1 << 25
    return (addr + 4 + imm) & 0xFFFFFFFF


text = d[TEXT_OFF:TEXT_OFF+TEXT_LEN]
for off in range(0, len(text) - 4, 2):
    hw1 = struct.unpack_from("<H", text, off)[0]
    if (hw1 & 0xF800) != 0xF000:
        continue
    hw2 = struct.unpack_from("<H", text, off + 2)[0]
    t = bl_target(hw1, hw2, TEXT_OFF + off)
    if t and PLT_OFF <= t < PLT_OFF + PLT_LEN:
        cnt[t] += 1
print()
print("被 BL 调用过的 PLT 桩数:", len(cnt))