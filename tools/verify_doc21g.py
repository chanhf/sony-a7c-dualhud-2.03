"""第七遍：查 .dynsym 找真实符号名，并看 0x845F0A 是不是长跳 veneer。只读。"""
import struct
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_LITTLE_ENDIAN

VU2 = r"D:\fw203\level_histo\a7c-dualhud\fw\viewUnified2.so"
d = open(VU2, "rb").read()

e_shoff = struct.unpack_from("<I", d, 0x20)[0]
e_shentsize = struct.unpack_from("<H", d, 0x2E)[0]
e_shnum = struct.unpack_from("<H", d, 0x30)[0]
e_shstrndx = struct.unpack_from("<H", d, 0x32)[0]
sh = []
for i in range(e_shnum):
    b = e_shoff + i * e_shentsize
    name, typ, flags, addr, off, size, link, info, align, entsize = struct.unpack_from("<IIIIIIIIII", d, b)
    sh.append(dict(name=name, typ=typ, addr=addr, off=off, size=size, link=link, entsize=entsize))

shstr = sh[e_shstrndx]["off"]


def shname(i):
    o = shstr + sh[i]["name"]
    return d[o:d.index(b"\0", o)].decode()


dynsym = dynstr = None
for i, s in enumerate(sh):
    if shname(i) == ".dynsym":
        dynsym = s
    if shname(i) == ".dynstr":
        dynstr = s
print("dynsym: off=%#x size=%#x entsize=%d" % (dynsym["off"], dynsym["size"], dynsym["entsize"]))
dstr = dynstr["off"]

syms = []
n = dynsym["size"] // dynsym["entsize"]
for i in range(n):
    b = dynsym["off"] + i * dynsym["entsize"]
    nm, val, size, info, other, shndx = struct.unpack_from("<IIIBBH", d, b)
    nameoff = dstr + nm
    end = d.index(b"\0", nameoff)
    syms.append((val & ~1, nameoff and d[nameoff:end].decode(errors="replace"), size, info, shndx, val))
print("符号数:", len(syms))

WANT = [0x845F0A, 0x24EC9C, 0x28A178, 0x27EBF8, 0x4FF92C, 0x4FF830, 0x4FED80,
        0x49AD40, 0x245B50, 0x244FFC, 0x245A6C, 0x244FC0, 0x245928, 0x245C34, 0x2459C8,
        0x282724, 0x183434, 0x183AF8, 0x24F560, 0x844CA2]
print()
print("=== 目标地址对应的动态符号 ===")
for w in WANT:
    hit = [s for s in syms if s[0] == w]
    if hit:
        for val, name, size, info, shndx, raw in hit:
            typ = info & 0xF
            print("  %#08x  %-60s size=%-6d type=%d shndx=%d" % (w, name, size, typ, shndx))
    else:
        print("  %#08x  (无动态符号)" % w)

print()
print("=== 0x183AF8 附近（是否 veneer）===")
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN)
for ins in md.disasm(d[0x183AE0:0x183B20], 0x183AE0):
    print("   %08x: %-8s %s" % (ins.address, ins.mnemonic, ins.op_str))