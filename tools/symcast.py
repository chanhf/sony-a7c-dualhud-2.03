"""解析 viewUnified2.so 的 .dynsym，按名字查地址，并把 cast 函数里的类 id 常量揪出来。

用法：
  python tools/symcast.py                 # 列出所有 *cast* 符号及其中出现的 32 位常量
  python tools/symcast.py --sym <子串>     # 反汇编名字含该子串的函数
"""
import argparse
import struct
import sys

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs

PATH = r"D:\fw203\level_histo\a7c-dualhud\fw\viewUnified2.so"
d = open(PATH, "rb").read()

e_shoff, = struct.unpack_from("<I", d, 0x20)
e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", d, 0x2E)
secs = []
for i in range(e_shnum):
    o = e_shoff + i * e_shentsize
    f = struct.unpack_from("<IIIIIIIIII", d, o)
    secs.append(dict(name=f[0], typ=f[1], flags=f[2], addr=f[3], off=f[4], size=f[5], link=f[6], entsize=f[9]))
sh = secs[e_shstrndx]
shstr = d[sh["off"]:sh["off"] + sh["size"]]


def secname(x):
    e = shstr.find(b"\0", x)
    return shstr[x:e].decode(errors="replace")


byname = {secname(s["name"]): s for s in secs}
ds, dstr = byname[".dynsym"], byname[".dynstr"]
strtab = d[dstr["off"]:dstr["off"] + dstr["size"]]

syms = []
n = ds["size"] // 16
for i in range(n):
    name, val, size, info, other, shndx = struct.unpack_from("<IIIIHH", d, ds["off"] + i * 16)
    if name == 0:
        continue
    e = strtab.find(b"\0", name)
    nm = strtab[name:e].decode(errors="replace")
    syms.append((nm, val, size, info, shndx))

md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)


def disasm_fn(addr, limit=0x400):
    """反汇编到第一次 pop {...,pc} / bx lr。符号值的 bit0 是 Thumb 标记，须清掉。"""
    addr &= ~1
    out = []
    for ins in md.disasm(d[addr:addr + limit], addr):
        out.append(ins)
        if ins.mnemonic in ("pop", "bx") and ("pc" in ins.op_str or ins.mnemonic == "bx"):
            break
        if len(out) > 200:
            break
    return out


def consts(ins_list):
    """返回 (常量列表, 注释)。movw/movt 成对时拼成 32 位。"""
    vals = []
    pending = {}
    for ins in ins_list:
        if ins.mnemonic in ("movw", "movw.w") and "#" in ins.op_str:
            try:
                reg, imm = ins.op_str.split(", #")
                pending[reg.strip()] = int(imm, 0)
            except ValueError:
                pass
        elif ins.mnemonic in ("movt", "movt.w") and "#" in ins.op_str:
            try:
                reg, imm = ins.op_str.split(", #")
                reg = reg.strip()
                if reg in pending:
                    vals.append(pending.pop(reg) | (int(imm, 0) << 16))
            except ValueError:
                pass
        elif ins.mnemonic == "ldr" and "[pc" in ins.op_str:
            # 取字面量
            try:
                base = ins.address + 4
                off = ins.op_str.split("#")[-1].rstrip("]")
                a = (base & ~3) + int(off, 0)
                v = struct.unpack_from("<I", d, a)[0]
                if 0x10000000 <= v <= 0xFFFFFFFF:
                    vals.append(v)
            except Exception:  # noqa: BLE001
                pass
        elif ins.mnemonic.startswith("cmp") and "#" in ins.op_str:
            try:
                vals.append(int(ins.op_str.split("#")[-1], 0))
            except ValueError:
                pass
    return vals


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sym", default=None)
    ap.add_argument("--only-cast", action="store_true")
    args = ap.parse_args()

    if args.sym:
        for nm, val, size, info, shndx in syms:
            if args.sym in nm:
                print("\n=== %s  @ %#x  size=%d" % (nm, val, size))
                for ins in disasm_fn(val):
                    print("   %#08x  %-10s %s %s" % (ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str))
                print("   常量:", [hex(v) for v in consts(disasm_fn(val))])
        return

    # 批量：所有 cast 函数，报常量
    print("cast 函数及常量：")
    for nm, val, size, info, shndx in syms:
        if "cast" not in nm or val == 0:
            continue
        iss = disasm_fn(val)
        cs = consts(iss)
        print("  %-70s @%#x  %s" % (nm, val, " ".join("%#010x" % v for v in cs[:4])))


if __name__ == "__main__":
    main()
