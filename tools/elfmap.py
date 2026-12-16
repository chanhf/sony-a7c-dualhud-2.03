"""离线：列 ELF PT_LOAD 并做 vaddr<->文件偏移换算（ELF32/ELF64 自适应）。

用法：python tools\\elfmap.py libobj
      python tools\\elfmap.py libobj v2f 0x5E859A4
"""
import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FILES = {"libobj": os.path.join(ROOT, "fw", "libObj.so"),
         "vu2": os.path.join(ROOT, "fw", "viewUnified2.so")}

k = sys.argv[1].lower()
data = open(FILES[k], "rb").read()
assert data[:4] == b"\x7fELF"
is64 = data[4] == 2
loads = []
if is64:
    phoff, = struct.unpack_from("<Q", data, 0x20)
    phentsize, phnum = struct.unpack_from("<HH", data, 0x36)
    for i in range(phnum):
        o = phoff + i * phentsize
        p_type, p_flags = struct.unpack_from("<II", data, o)
        p_offset, p_vaddr, p_paddr, p_filesz, p_memsz = struct.unpack_from("<QQQQQ", data, o + 8)
        if p_type == 1:
            loads.append((p_offset, p_vaddr, p_filesz, p_memsz))
else:
    phoff, = struct.unpack_from("<I", data, 0x1C)
    phentsize, phnum = struct.unpack_from("<HH", data, 0x2A)
    for i in range(phnum):
        o = phoff + i * phentsize
        p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align = \
            struct.unpack_from("<8I", data, o)
        if p_type == 1:
            loads.append((p_offset, p_vaddr, p_filesz, p_memsz))

print("%s  %s  段数 %d" % (os.path.basename(FILES[k]), "ELF64" if is64 else "ELF32", len(loads)))
for off, va, fsz, msz in loads:
    print("  PT_LOAD off=0x%08X vaddr=0x%08X filesz=0x%08X memsz=0x%08X" % (off, va, fsz, msz))

if len(sys.argv) > 3:
    mode, val = sys.argv[2], int(sys.argv[3], 0)
    if mode == "v2f":
        for off, va, fsz, msz in loads:
            if va <= val < va + msz:
                print("vaddr 0x%X -> 文件 0x%X（段内 +0x%X）" % (val, off + (val - va), val - va))
                break
        else:
            print("vaddr 0x%X 不在任何 PT_LOAD" % val)
    else:
        for off, va, fsz, msz in loads:
            if off <= val < off + fsz:
                print("文件 0x%X -> vaddr 0x%X" % (val, va + (val - off)))
                break