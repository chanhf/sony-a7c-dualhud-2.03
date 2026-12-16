"""筛出 ViewStlrec 里 "UserGetLayoutMode() 之后紧跟 cmp #4" 的分支点。

用法: python tools\scan_mode4.py [--win 10]
输出 out\mode4_sites.txt
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import callers as C
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from elftools.elf.elffile import ELFFile

GOT = 0xB867A4  # ViewBaseProduct::UserGetLayoutMode


def nearest(syms, addr):
    lo, hi, best = 0, len(syms) - 1, None
    while lo <= hi:
        mid = (lo + hi) // 2
        if syms[mid][0] <= addr:
            best, lo = syms[mid], mid + 1
        else:
            hi = mid - 1
    return best


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--win", type=int, default=10)
    a = ap.parse_args()
    f = open("fw/viewUnified2.so", "rb")
    elf = ELFFile(f)
    d = open("fw/viewUnified2.so", "rb").read()
    syms = sorted({(s["st_value"] & ~1, s.name)
                   for s in elf.get_section_by_name(".dynsym").iter_symbols()
                   if s["st_value"] and s["sh_stndx" if False else "st_shndx"] != "SHN_UNDEF"})
    hits, _ = C.call_sites(elf, f, {GOT: "mode"}, verify=True)
    sites = [x[0] for x in hits["mode"]]
    print("UserGetLayoutMode 调用点 %d 个" % len(sites))
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    md.detail = False
    out = []
    for s in sites:
        start = s - 4
        ins = list(md.disasm(d[start:start + 4 * a.win], start))
        if not ins:
            continue
        r0 = None
        # blx 之后 r0 就是返回值
        rest = [i for i in ins if i.address > s]
        flag4 = None
        for i in rest[:6]:
            if i.mnemonic == "cmp" and i.op_str == "r0, #4":
                flag4 = i.address
                break
            if i.mnemonic.startswith("b") and i.mnemonic not in ("bl", "blx", "bfi"):
                break
            if i.mnemonic in ("mov", "movs") and i.op_str.startswith("r0,"):
                break
        if flag4 is None:
            continue
        near = nearest(syms, s)
        nxt = [i for i in rest[:6] if i.mnemonic.startswith("b") or i.mnemonic in ("beq", "bne")]
        br = nxt[0] if nxt else None
        out.append("call %#x  cmp4 %#x  %s+%#x   -> %s" %
                   (s, flag4, near[1].split("::")[-1][:44], s - near[0],
                    ("%s %s" % (br.mnemonic, br.op_str)) if br else "?"))
    open(os.path.join("out", "mode4_sites.txt"), "w", encoding="utf-8").write("\n".join(out))
    print("\n".join(out))
    print("命中 %d 处" % len(out))


if __name__ == "__main__":
    main()
