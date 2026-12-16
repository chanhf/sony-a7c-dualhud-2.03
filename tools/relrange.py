"""把 .data.rel.ro 的一段按 4 字节展开，并标出每个字的重定位目标符号。

用法：
  python tools/relrange.py fw/viewUnified2.so 0xb12b00 0xb12d80
"""
import struct
import sys

from elftools.elf.elffile import ELFFile

path = sys.argv[1]
lo = int(sys.argv[2], 0)
hi = int(sys.argv[3], 0)
raw = open(path, "rb").read()
elf = ELFFile(open(path, "rb"))

# vaddr -> file offset
segs = []
for seg in elf.iter_segments():
    if seg["p_type"] == "PT_LOAD" and seg["p_filesz"]:
        segs.append((seg["p_vaddr"], seg["p_vaddr"] + seg["p_filesz"], seg["p_offset"]))


def va2off(va):
    for l, h, o in segs:
        if l <= va < h:
            return o + (va - l)
    return None


rel = {}
dynsym = elf.get_section_by_name(".dynsym")
names = [s.name for s in dynsym.iter_symbols()]
for secname in (".rel.dyn", ".rel.plt"):
    sec = elf.get_section_by_name(secname)
    if sec is None:
        continue
    for r in sec.iter_relocations():
        off = r.entry["r_offset"]
        if lo <= off < hi:
            si = r.entry["r_info_sym"]
            rel[off] = (names[si] if si < len(names) else "?", r.entry["r_info_type"])

off = va2off(lo)
if off is None:
    raise SystemExit("地址不在 PT_LOAD 内")
for i in range(0, hi - lo, 4):
    va = lo + i
    w = struct.unpack_from("<I", raw, off + i)[0]
    tag = ""
    if va in rel:
        nm, typ = rel[va]
        tag = "  <- rel sym=%s type=%d" % (nm[:70], typ)
    print("%#010x  %08x%s" % (va, w, tag))
