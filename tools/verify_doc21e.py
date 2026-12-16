"""第五遍：定位真正比较页2/页3视图 id 的代码，并给出所属函数。只读。"""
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


entries = set()
for off in range(0, len(text) - 4, 2):
    hw1 = struct.unpack_from("<H", text, off)[0]
    if (hw1 & 0xF800) != 0xF000:
        continue
    hw2 = struct.unpack_from("<H", text, off + 2)[0]
    t = bl_target(hw1, hw2, TEXT_OFF + off)
    if t is not None:
        entries.add(t)

ENT = sorted(entries)


def owner(addr):
    import bisect
    i = bisect.bisect_right(ENT, addr) - 1
    return ENT[i] if i >= 0 else None


def show(addr, ln, title):
    print()
    print("=== %s   [%#x, %d B]  所属函数入口=%s ===" % (title, addr, ln, hex(owner(addr) or 0)))
    off = addr - TEXT_OFF
    for ins in md.disasm(text[off:off+ln], addr):
        print("  %08x: %-8s %s" % (ins.address, ins.mnemonic, ins.op_str))


show(0x24ed40, 0x90, "比较两视图 id #1")
show(0x27ec10, 0x50, "比较两视图 id #2")
show(0x28a1a0, 0x150, "比较两视图 id #3")

# 0x125d8 属于哪个段？读 ELF 节头
e_shoff = struct.unpack_from("<I", d, 0x20)[0]
e_shentsize = struct.unpack_from("<H", d, 0x2E)[0]
e_shnum = struct.unpack_from("<H", d, 0x30)[0]
e_shstrndx = struct.unpack_from("<H", d, 0x32)[0]
sh = []
for i in range(e_shnum):
    b = e_shoff + i*e_shentsize
    name, typ, flags, addr, off, size = struct.unpack_from("<IIIIII", d, b)
    sh.append((name, typ, addr, off, size))
strtab_off = sh[e_shstrndx][3]
print()
print("=== 0x125d8 所在节 ===")
for name, typ, addr, off, size in sh:
    if size and off <= 0x125d8 < off+size:
        nm = d[strtab_off+name:d.index(b"\0", strtab_off+name)].decode()
        print("  %s  off=%#x size=%#x addr=%#x" % (nm, off, size, addr))