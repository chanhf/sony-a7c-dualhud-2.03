"""按关键字统计 PLT 调用点，并标注每个调用点所属的最近导出符号。

用法: python tools\scan_calls.py [--addr 0xXXXX] 关键字...
输出 out\scan_calls.txt
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import callers as C
from elftools.elf.elffile import ELFFile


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
    args = sys.argv[1:]
    addrs = []
    keys = []
    i = 0
    while i < len(args):
        if args[i] == "--addr":
            addrs.append((int(args[i + 1], 16), "@%s" % args[i + 1]))
            i += 2
        else:
            keys.append(args[i])
            i += 1
    f = open("fw/viewUnified2.so", "rb")
    elf = ELFFile(f)
    syms = sorted({(s["st_value"] & ~1, s.name)
                   for s in elf.get_section_by_name(".dynsym").iter_symbols()
                   if s["st_value"] and s["st_shndx"] != "SHN_UNDEF"})
    allnames = {s.name for s in elf.get_section_by_name(".dynsym").iter_symbols()}
    names = [n for n in allnames if any(k.lower() in n.lower() for k in keys)]
    tg = {}
    for n in names:
        for slot, _s, _t in C.sym_slots(elf, n):
            tg[slot] = n
    for a, lab in addrs:
        tg[a] = lab
    hits, dropped = C.call_sites(elf, f, tg, verify=True)
    rows = sorted(hits.items(), key=lambda kv: -len(kv[1]))
    out = ["符号 %d / 目标 %d / 丢弃 %d" % (len(names), len(tg), dropped), ""]
    for lab, v in rows:
        out.append("%5d  %s" % (len(v), lab))
        for a, kind in v[:8]:
            near = nearest(syms, a)
            out.append("        %#x %-4s  in %s+%#x" % (a, kind, near[1].split("::")[-1][:48], a - near[0]))
    os.makedirs("out", exist_ok=True)
    open(os.path.join("out", "scan_calls.txt"), "w", encoding="utf-8").write("\n".join(out))
    print("\n".join(out[:60]))


if __name__ == "__main__":
    main()
