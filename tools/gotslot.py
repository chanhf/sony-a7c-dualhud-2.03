"""给一个导入符号名，求出它在目标 .so 里的 GOT 槽地址，再找出引用该槽的代码位置。

用法：
  python tools/gotslot.py fw/viewUnified2.so _ZN2ux6wgtlay15LayoutConverter23getLayoutMasterWidgetIDEjRj
"""
import struct
import sys

from elftools.elf.elffile import ELFFile

path, symname = sys.argv[1], sys.argv[2]
raw = open(path, "rb").read()
elf = ELFFile(open(path, "rb"))

dynsym = elf.get_section_by_name(".dynsym")
idx = None
for i, s in enumerate(dynsym.iter_symbols()):
    if s.name == symname:
        idx = i
        break
print("符号下标:", idx, " 名字:", symname if idx is not None else "(未找到)")
if idx is None:
    sys.exit(1)

slots = []
for secname in (".rel.dyn", ".rel.plt", ".rela.dyn", ".rela.plt"):
    sec = elf.get_section_by_name(secname)
    if sec is None:
        continue
    for r in sec.iter_relocations():
        if r.entry["r_info_sym"] == idx:
            slots.append((r.entry["r_offset"], secname, r.entry["r_info_type"]))
print("GOT 槽:")
for off, secname, typ in slots:
    print("   %#010x  (%s, type %d)" % (off, secname, typ))

# 段映射：vaddr -> file offset
segs = []
for seg in elf.iter_segments():
    if seg["p_type"] == "PT_LOAD" and seg["p_filesz"]:
        segs.append((seg["p_vaddr"], seg["p_vaddr"] + seg["p_filesz"],
                     seg["p_offset"], seg["p_filesz"]))


def va2off(va):
    for lo, hi, off, size in segs:
        if lo <= va < hi:
            return off + (va - lo)
    return None


def off2va(o):
    for lo, hi, off, size in segs:
        if off <= o < off + size:
            return lo + (o - off)
    return None


for va, secname, typ in slots:
    pat = struct.pack("<I", va)
    hits = []
    i = raw.find(pat)
    while i >= 0:
        hits.append(off2va(i))
        i = raw.find(pat, i + 1)
    print("\n槽 %#x 被 %d 处字面量引用（候选 ldr [pc,#..] 的池）:" % (va, len(hits)))
    for h in hits[:20]:
        print("   %#x" % h if h is not None else "   ?")
