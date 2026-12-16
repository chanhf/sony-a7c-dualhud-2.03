"""修正 PLT 换算后，重算『Level 类 API 的真实调用点』。

用法: python tools\scan_level_apis.py [关键字...]
默认关键字取水平仪相关。输出每个符号的 GOT 槽、PLT 桩、调用点数与前几个调用点。
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import callers as C
from elftools.elf.elffile import ELFFile

KEY = ("IconLevelBar", "IconLevel", "LevelBar", "WaterLevel", "DigitalLevel",
       "LevelNotify", "LevelIcon", "LevelIndicator", "LevelGauge")


def main():
    keys = sys.argv[1:] or list(KEY)
    f = open("fw/viewUnified2.so", "rb")
    elf = ELFFile(f)
    names = [s.name for s in elf.get_section_by_name(".dynsym").iter_symbols()
             if any(k in s.name for k in keys)]
    tg = {}
    for n in names:
        for slot, _sec, _typ in C.sym_slots(elf, n):
            tg[slot] = n
    print("符号 %d 个 / 待验槽 %d 个" % (len(names), len(tg)))
    hits, dropped = C.call_sites(elf, f, tg, verify=True)
    rows = sorted(hits.items(), key=lambda kv: -len(kv[1]))
    for lab, v in rows:
        slot = next(k for k, x in tg.items() if x == lab)
        print("%5d  slot=%#010x  %s" % (len(v), slot, lab))
        for a, kind in v[:3]:
            print("         %#x %s" % (a, kind))
    print("丢弃 %d" % dropped)


if __name__ == "__main__":
    main()
