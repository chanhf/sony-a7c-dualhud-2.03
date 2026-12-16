"""找出 viewUnified2.so 里所有"从 GOT 槽间接调用 getLayoutMasterWidgetID"的调用点。

原理：ARM32 里这种调用长这样
    ldr r3, [pc, #imm]     ; 字面池里的 GOT 槽地址
    ...
    blx r3
所以：
  1) 从 .rel.dyn 取出该符号的全部 GOT 槽虚拟地址；
  2) 扫 .text 里所有 `ldr rX,[pc,#imm]`，算出目标地址，落在槽表里就记账；
  3) 打印该处的反汇编窗口，并向后找 12 条指令内的 `blx rX`。
"""
import struct
import sys
import io
import contextlib

from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB

PATH = r"D:\fw203\level_histo\a7c-dualhud\fw\viewUnified2.so"
import os
SYM = os.environ.get("ZV_SYM","_ZN2ux6wgtlay15LayoutConverter23getLayoutMasterWidgetIDEjRj")

f = open(PATH, "rb")
e = ELFFile(f)
symtab = e.get_section_by_name(".dynsym")
rel = e.get_section_by_name(".rel.dyn")
text = e.get_section_by_name(".text")
tbase, tsize, tdata = text["sh_addr"], text["sh_size"], text.data()

idx = None
for i in range(symtab.num_symbols()):
    s = symtab.get_symbol(i)
    if s.name == SYM:
        idx = i
        break
print("符号下标:", idx)

slots = []
for r in rel.iter_relocations():
    if r["r_info_sym"] == idx:
        slots.append(r["r_offset"])
slots = sorted(set(slots))
print("GOT 槽数量:", len(slots))
print("前 5 个:", [hex(x) for x in slots[:5]])

slotset = set(slots)
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
md.detail = True

hits = []
# 逐 2 字节扫 Thumb 半字，识别 ldr (imm) 且 Rn=pc
for off in range(0, tsize - 4, 2):
    hw = struct.unpack_from("<H", tdata, off)[0]
    # Thumb: 01001 Rt imm8  ->  LDR Rt,[PC,#imm8*4]
    if (hw & 0xF800) == 0x4800:
        rt = (hw >> 8) & 7
        imm = (hw & 0xFF) * 4
        addr = tbase + off
        lit = ((addr + 4) & ~3) + imm
        if lit in slotset:
            hits.append((addr, rt, lit))

print("命中调用点在 .text 中的个数:", len(hits))
for addr, rt, lit in hits:
    off = addr - tbase
    code = tdata[off:off + 40]
    lines = []
    for ins in md.disasm(code, addr):
        lines.append("      %#08x  %-8s %s" % (ins.address, ins.mnemonic, ins.op_str))
        if len(lines) >= 8:
            break
    print("\n  >>> %#x  ldr r%d, =%#x (GOT)" % (addr, rt, lit))
    print("\n".join(lines))
