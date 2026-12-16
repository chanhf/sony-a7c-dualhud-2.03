"""扫描 viewUnified2.so 中对指定地址（如 0x2499e8）的引用：指针表项与 BL/BLX 调用点。

用法:
  python -B tools/refs_to.py 0x2499e8 0x249a00
输出:
  每个目标：文件偏移、所在段、类型（ptr / bl / blx）
"""
import struct
import sys

SO = r"D:\fw203\level_histo\a7c-dualhud\fw\viewUnified2.so"

# 段落（文件偏移区间，来自已知 ELF 布局）
SEGS = [
    (0x000000, 0x0AE52D0, "PT_LOAD1 r-x (off==vaddr)"),
    (0x0AE52D0, 0x0CF9444, "PT_LOAD2 rw (off 0xAE52D0 -> vaddr 0xAED2D0)"),
]

SECTIONS = [
    (0x180D2C, 0x180D2C + 0x8000, ".plt"),
    (0x189D88, 0x189D88 + 0x6F8370, ".text"),
    (0x882100, 0x882100 + 0x1AF3C3, ".rodata"),
    (0xAEEE28, 0xAEEE28 + 0x95324, ".data.rel.ro"),
    (0xB91678, 0xB91678 + 0x16FDCC, ".data"),
    (0xD01448, 0xD01448 + 0x9E544, ".bss"),
]


def where(off):
    for lo, hi, name in SECTIONS:
        if lo <= off < hi:
            return "%s+0x%x" % (name, off - lo)
    for lo, hi, name in SEGS:
        if lo <= off < hi:
            return "%s+0x%x" % (name, off - lo)
    return "?"


def vaddr_of_off(off):
    """PT_LOAD1 段内文件偏移 == 虚拟地址；PT_LOAD2 段需 +0x8000。"""
    if off < 0x0AE52D0:
        return off
    return off + 0x8000


def main():
    targets = [int(a, 0) for a in sys.argv[1:]] or [0x2499E8, 0x249A00]
    data = open(SO, "rb").read()
    print("文件 %d 字节" % len(data))
    for t in targets:
        print("\n=== 目标 0x%x ===" % t)
        # 1. 指针表项（thumb 位 +1）
        for val, label in ((t, "ARM 状态"), (t | 1, "Thumb 状态")):
            needle = struct.pack("<I", val)
            hits, start = [], 0
            while True:
                i = data.find(needle, start)
                if i < 0:
                    break
                hits.append(i)
                start = i + 1
            print("  指针值 0x%08x (%s): %d 处" % (val, label, len(hits)))
            for i in hits[:12]:
                # 对齐的话多半是 vtable / 函数指针表
                print("    off=0x%x  vaddr=0x%x  %s" % (i, vaddr_of_off(i), where(i)))
            if len(hits) > 12:
                print("    ...(共 %d 处)" % len(hits))
        # 2. BL / BLX 调用点（Thumb-2: F000-F7FF 首半字）
        calls = []
        for i in range(0, len(data) - 4, 2):
            hw1, hw2 = struct.unpack_from("<HH", data, i)
            if (hw1 & 0xF800) != 0xF000:
                continue
            if (hw2 & 0xD000) not in (0xD000, 0xC000, 0xE000):
                continue
            s = (hw1 >> 10) & 1
            j1 = (hw2 >> 13) & 1
            j2 = (hw2 >> 11) & 1
            imm10 = hw1 & 0x3FF
            imm11 = hw2 & 0x7FF
            i1 = 1 - (j1 ^ s)
            i2 = 1 - (j2 ^ s)
            imm = (s << 24) | (i1 << 23) | (i2 << 22) | (imm10 << 12) | (imm11 << 1)
            if s:
                imm -= (1 << 25)
            tgt = vaddr_of_off(i) + 4 + imm
            if tgt == t:
                kind = "BLX" if (hw2 & 0xD000) == 0xC000 else "BL"
                calls.append((i, kind))
        print("  BL/BLX 调用点: %d 处" % len(calls))
        for i, kind in calls[:16]:
            print("    off=0x%x  vaddr=0x%x  %s  (%s)" % (i, vaddr_of_off(i), kind, where(i)))
        if len(calls) > 16:
            print("    ...(共 %d 处)" % len(calls))


if __name__ == "__main__":
    main()
