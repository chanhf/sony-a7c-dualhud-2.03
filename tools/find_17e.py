"""离线：按函数符号边界逐函数反汇编，找 [r,#0x17e] 的读/写（避免线性扫描失步）。"""
import sys
from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
P=r"D:\fw203\level_histo\a7c-dualhud\fw\libObj.so"
raw=open(P,"rb").read()
e=ELFFile(open(P,"rb"))
funcs={}
for sec in (".dynsym",".symtab"):
    s=e.get_section_by_name(sec)
    if not s: continue
    for sy in s.iter_symbols():
        if sy["st_value"] and sy.name and sy["st_info"]["type"]=="STT_FUNC" and sy["st_size"]:
            funcs.setdefault(sy["st_value"] & ~1, (sy.name, sy["st_size"]))
print("有尺寸的函数:", len(funcs))
md=Cs(CS_ARCH_ARM, CS_MODE_THUMB)
rd=[]; wr=[]; self_ok=False
for va,(name,sz) in funcs.items():
    data=raw[va:va+sz]
    for ins in md.disasm(data, va):
        if "#0x17e]" not in ins.op_str: continue
        if ins.mnemonic.startswith("ldr"):
            rd.append((va,name,ins.address,ins.mnemonic,ins.op_str))
            if "getLevel" in name: self_ok=True
        elif ins.mnemonic.startswith("str"):
            wr.append((va,name,ins.address,ins.mnemonic,ins.op_str))
print("getLevel 自检:", "通过" if self_ok else "未命中（说明该方法失效）")
print("\n=== 读 +0x17e: %d 处 ===" % len(rd))
for f,n,a,m,o in rd: print("  %-52s +0x%X  0x%06X %-8s %s" % (n, a-f, a, m, o))
print("\n=== 写 +0x17e: %d 处 ===" % len(wr))
for f,n,a,m,o in wr: print("  %-52s +0x%X  0x%06X %-8s %s" % (n, a-f, a, m, o))
