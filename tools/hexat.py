import sys
from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_ARM

path = sys.argv[1]
va = int(sys.argv[2], 0)
n = int(sys.argv[3], 0) if len(sys.argv) > 3 else 48

f = open(path, "rb")
e = ELFFile(f)
print("sections:")
for s in e.iter_sections():
    if s["sh_addr"] or s.name in (".text", ".got", ".data", ".data.rel.ro"):
        print(f"  {s.name:<16} addr={s['sh_addr']:#010x} off={s['sh_offset']:#08x} size={s['sh_size']:#x} flags={s['sh_flags']:#x}")

off = None
for seg in e.iter_segments():
    if seg["p_type"] == "PT_LOAD" and seg["p_vaddr"] <= va < seg["p_vaddr"] + seg["p_filesz"]:
        off = seg["p_offset"] + (va - seg["p_vaddr"])
        print(f"mapped by PT_LOAD vaddr={seg['p_vaddr']:#x} off={seg['p_offset']:#x} -> file off {off:#x}")
        break
f.seek(off or 0)
data = f.read(n)
print("bytes:", data.hex(" "))

for mode, name in ((CS_MODE_THUMB, "THUMB"), (CS_MODE_ARM, "ARM")):
    md = Cs(CS_ARCH_ARM, mode)
    print(f"-- {name} @ {va:#x}")
    for insn in md.disasm(data, va & ~1 if mode == CS_MODE_THUMB else va & ~3):
        print(f"   {insn.address:#010x} {insn.bytes.hex():<10} {insn.mnemonic:<8} {insn.op_str}")
