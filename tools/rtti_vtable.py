"""从 RTTI 名字串反查 typeinfo，再反查 vtable，打印两个类的虚表并给出差异。

链：
  name 串（如 N13LG_viewstlrec24LayoutST_NORMAL_LEVEL_LRE）
    -> 某处 4 字节字 == name 的 vaddr      （typeinfo +4 的 name 指针）
    -> 某处 4 字节字 == typeinfo 的 vaddr  （vtable 地址点前一个字）
    -> vtable 地址点 = 命中位置 + 4

用法：
  python tools/rtti_vtable.py fw/viewUnified2.so NAME  [NAME2 ...]
"""
import struct
import sys

from elftools.elf.elffile import ELFFile


def sections(elf):
    out = []
    for s in elf.iter_sections():
        if s["sh_addr"] and s["sh_size"]:
            out.append((s["sh_addr"], s["sh_addr"] + s["sh_size"],
                        s["sh_offset"], s["sh_size"], s.name))
    return out


def off2va(secs, off):
    for lo, hi, soff, size, name in secs:
        if soff <= off < soff + size:
            return lo + (off - soff), name
    return None, None


def va2off(secs, va):
    for lo, hi, soff, size, name in secs:
        if lo <= va < hi:
            return soff + (va - lo), name
    return None, None


def find_words(data, secs, value):
    """在可读段里找所有等于 value 的 4 字节字，返回文件偏移列表。"""
    pat = struct.pack("<I", value)
    hits = []
    i = data.find(pat)
    while i >= 0:
        hits.append(i)
        i = data.find(pat, i + 1)
    return hits


def main():
    path = sys.argv[1]
    names = sys.argv[2:]
    raw = open(path, "rb").read()
    elf = ELFFile(open(path, "rb"))
    secs = sections(elf)
    print("段：")
    for lo, hi, soff, size, name in secs:
        if name in (".text", ".rodata", ".data.rel.ro", ".data", ".dynsym"):
            print("   %-12s %#010x-%#010x  file %#x" % (name, lo, hi, soff))

    for nm in names:
        print("\n=== %s ===" % nm)
        needle = nm.encode() + b"\x00"
        pos = raw.find(needle)
        if pos < 0:
            print("   名字串没找到")
            continue
        nva, nsec = off2va(secs, pos)
        print("   name 串 file %#x -> vaddr %#x (%s)" % (pos, nva, nsec))

        ti = []
        for h in find_words(raw, secs, nva):
            hva, hsec = off2va(secs, h)
            # typeinfo 的 name 指针在 +4，所以 typeinfo 起点 = 命中 - 4
            ti.append((hva - 4, hsec, hva))
        print("   引用该串的位置 %d 个（按 typeinfo 起点）:" % len(ti))
        for t in ti[:6]:
            print("      typeinfo=%#x  (%s)  字段位置=%#x" % t)

        for tva, _, _ in ti[:3]:
            vt_candidates = []
            for h in find_words(raw, secs, tva):
                hva, _ = off2va(secs, h)
                vt_candidates.append(hva + 4)   # 地址点
            print("   typeinfo %#x 被 %d 处引用，候选 vtable 地址点: %s"
                  % (tva, len(vt_candidates), ["%#x" % v for v in vt_candidates[:6]]))
            for vt in vt_candidates[:2]:
                off, sec = va2off(secs, vt)
                if off is None:
                    continue
                slots = struct.unpack_from("<24I", raw, off)
                print("      地址点 %#x (%s) 前 24 槽:" % (vt, sec))
                print("        " + " ".join("%08x" % s for s in slots))


if __name__ == "__main__":
    main()
