"""在 libObj.so 里查 compass_util_* 与 PAS_WaterLeveling 的调用者。

用法: python tools\scan_libobj_compass.py
输出 out\libobj_compass.txt
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import callers as C
from elftools.elf.elffile import ELFFile

TARGETS = [
    "compass_util_GetDirection",
    "compass_util_ThetaFilter",
    "compass_util_ResetLevel",
    "compass_util_GetConfigData",
    "_ZN17PAS_WaterLeveling4castEPN2ux6wgtsys6WidgetE",
    "_ZN17PAS_WaterLeveling9stopBlinkEv",
    "_ZN17PAS_WaterLeveling10startBlinkE10WGT_Period",
]


def main():
    f = open("fw/libObj.so", "rb")
    elf = ELFFile(f)
    syms = sorted({(s["st_value"] & ~1, s.name)
                   for s in elf.get_section_by_name(".dynsym").iter_symbols()
                   if s["st_value"]})
    defs = {n: v for v, n in syms}
    tg = {}
    for n in TARGETS:
        v = defs.get(n)
        if v is None:
            print("未定义:", n)
            continue
        tg[v] = "%s(@%#x)" % (n, v)
    hits, dropped = C.call_sites(elf, f, tg, verify=True)

    def near(a):
        lo, hi, best = 0, len(syms) - 1, None
        while lo <= hi:
            mid = (lo + hi) // 2
            if syms[mid][0] <= a:
                best, lo = syms[mid], mid + 1
            else:
                hi = mid - 1
        return best

    out = []
    for lab, v in hits.items():
        out.append("%4d  %s" % (len(v), lab))
        for a, kind in v[:12]:
            n = near(a)
            out.append("        %#x %-4s in %s+%#x" % (a, kind, n[1].split("::")[-1][:50], a - n[0]))
    out.append("丢弃 %d" % dropped)
    os.makedirs("out", exist_ok=True)
    open(os.path.join("out", "libobj_compass.txt"), "w", encoding="utf-8").write("\n".join(out))
    print("\n".join(out))


if __name__ == "__main__":
    main()
