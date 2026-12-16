"""在 viewUnified2.so 里找可执行段内的全零洞穴，并核对 UserGetLayoutMode 现场。

只读离线分析，不碰相机。
"""
import struct
import sys

PATH = r"D:\fw203\level_histo\a7c-dualhud\fw\viewUnified2.so"
d = open(PATH, "rb").read()

# ELF32/64 判别
is64 = d[4] == 2
print("ELF64" if is64 else "ELF32", "size", len(d))
if is64:
    e_shoff, = struct.unpack_from("<Q", d, 0x28)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", d, 0x3A)
else:
    e_shoff, = struct.unpack_from("<I", d, 0x20)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", d, 0x2E)

secs = []
for i in range(e_shnum):
    o = e_shoff + i * e_shentsize
    if is64:
        name, typ, flags, addr, off, size, link, info, align, entsize = struct.unpack_from("<IIQQQQIIQQ", d, o)
    else:
        name, typ, flags, addr, off, size, link, info, align, entsize = struct.unpack_from("<IIIIIIIIII", d, o)
    secs.append(dict(name=name, typ=typ, flags=flags, addr=addr, off=off, size=size, align=align))

strtab = secs[e_shstrndx]
names = d[strtab["off"]:strtab["off"] + strtab["size"]]


def nm(x):
    e = names.find(b"\0", x)
    return names[x:e].decode(errors="replace")


SHF_EXECINSTR = 0x4
exec_secs = [s for s in secs if s["flags"] & SHF_EXECINSTR and s["typ"] != 8]
for s in secs:
    if s["typ"] == 8:
        continue
    print("  %-14s flags=%#x addr=%#x off=%#x size=%#x" % (nm(s["name"]), s["flags"], s["addr"], s["off"], s["size"]))
print("可执行段:", [nm(s["name"]) for s in exec_secs])

SITE = 0x49D96C
print("\n挂钩点 %#x 字节: %s" % (SITE, d[SITE:SITE + 8].hex(" ")))

# 在可执行段内找长度 >=64 的全零块，报告其后是否紧邻非零代码
cands = []
for s in exec_secs:
    blob = d[s["off"]:s["off"] + s["size"]]
    i = 0
    n = len(blob)
    while i < n:
        if blob[i] == 0:
            j = i
            while j < n and blob[j] == 0:
                j += 1
            if j - i >= 64:
                cands.append((j - i, s["addr"] + i, nm(s["name"]), i, n))
            i = j
        else:
            i += 1

cands.sort(key=lambda x: -x[0])
print("\n零块候选（长度, 虚拟地址, 段, 段内偏移, 段长）:")
for c in cands[:15]:
    run, va, sn, i, n = c
    print("  %6d B  %#010x  %s  off=%#x/%#x  %s" %
          (run, va, sn, i, n, "段尾填充" if i + run == n else "段中"))

print("\n与挂钩点距离（±16MB 限制）:")
for c in cands[:15]:
    print("  %#010x  %+d" % (c[1], c[1] - (SITE + 4)))
