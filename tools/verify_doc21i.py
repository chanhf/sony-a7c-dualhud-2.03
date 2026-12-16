"""第九遍：搞清 0x180D2C 区到底是 .plt 还是 ARM veneer，并做一次真正的 PLT 解析尝试。只读。"""
import struct
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB, CS_MODE_LITTLE_ENDIAN

VU2 = r"D:\fw203\level_histo\a7c-dualhud\fw\viewUnified2.so"
d = open(VU2, "rb").read()

e_shoff = struct.unpack_from("<I", d, 0x20)[0]
ent = struct.unpack_from("<H", d, 0x2E)[0]
num = struct.unpack_from("<H", d, 0x30)[0]
si = struct.unpack_from("<H", d, 0x32)[0]
secs = []
for i in range(num):
    b = e_shoff + i * ent
    f = struct.unpack_from("<IIIIIIIIII", d, b)
    secs.append(dict(name=f[0], typ=f[1], flags=f[2], addr=f[3], off=f[4], size=f[5], entsize=f[9]))
strtab = secs[si]["off"]
for s in secs:
    o = strtab + s["name"]
    s["nm"] = d[o:d.index(b"\0", o)].decode(errors="replace")

print("=== 节表（前 30 个）===")
for s in secs[:30]:
    if s["size"]:
        print("  %-20s addr=%08x off=%08x size=%08x flags=%#x" % (s["nm"], s["addr"], s["off"], s["size"], s["flags"]))

ma = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
print()
print("=== 0x183AA0..0x183B20 按 ARM 解码 ===")
for ins in ma.disasm(d[0x183AA0:0x183B20], 0x183AA0):
    print("   %08x: %-8s %s" % (ins.address, ins.mnemonic, ins.op_str))

# 找 Check 的 relocation
sym_idx = None
ds = next(s for s in secs if s["nm"] == ".dynsym")
for i in range(ds["size"] // ds["entsize"]):
    b = ds["off"] + i * ds["entsize"]
    nm, val, size, info, other, shndx = struct.unpack_from("<IIIBBH", d, b)
    if val & ~1 == 0x845F0A:
        sym_idx = i
print()
print("Check_PAS_WaterLeveling 的 .dynsym 序号:", sym_idx)

RELT = {2: "R_ARM_ABS32", 21: "R_ARM_GLOB_DAT", 22: "R_ARM_JUMP_SLOT", 17: "R_ARM_TARGET1"}
for nm in (".rel.dyn", ".rel.plt", ".rela.dyn", ".rela.plt"):
    s = next((x for x in secs if x["nm"] == nm), None)
    if not s or not s["size"]:
        continue
    n = s["size"] // 8
    hits = 0
    print()
    print("=== %s  条目 %d ===" % (nm, n))
    for i in range(n):
        off, info = struct.unpack_from("<II", d, s["off"] + i * 8)
        sidx, rtyp = info >> 8, info & 0xFF
        if sidx == sym_idx:
            print("   r_offset=%#010x type=%d %s" % (off, rtyp, RELT.get(rtyp, "?")))
            hits += 1
    if hits == 0:
        print("   （无该符号的重定位）")