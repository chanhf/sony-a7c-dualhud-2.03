"""找出「返回某个 32 位常量的叶子函数」及其调用者。

A7C 的 viewUnified2.so 里，布局资源 id（0x020080xx）由一批极小的 thunk 返回：
    80 b5        push {r7, lr}
    00 af        add  r7, sp, #0
    00 48        ldr  r0, [pc, #0]
    80 bd        pop  {r7, pc}
    xx xx xx xx  .word <resource id>
用法：
  python const_thunks.py --elf fw/viewUnified2.so --val 0x02008029
"""
import argparse
import struct

from elftools.elf.elffile import ELFFile

THUNK = bytes.fromhex("80b500af004880bd")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--elf", required=True)
    ap.add_argument("--val", required=True)
    args = ap.parse_args()

    v = int(args.val, 0)
    data = open(args.elf, "rb").read()
    elf = ELFFile(open(args.elf, "rb"))

    def va_of(off):
        for seg in elf.iter_segments():
            if seg["p_type"] != "PT_LOAD":
                continue
            if seg["p_offset"] <= off < seg["p_offset"] + seg["p_filesz"]:
                return seg["p_vaddr"] + (off - seg["p_offset"])
        return None

    needle = struct.pack("<I", v)
    thunks = []
    pos = data.find(needle)
    while pos != -1:
        if pos >= 8 and data[pos - 8:pos] == THUNK:
            thunks.append(va_of(pos - 8))
        pos = data.find(needle, pos + 1)

    print(f"{args.elf}: {v:#010x} thunks = {len(thunks)}")
    for t in thunks:
        print(f"  thunk @ {t:#010x}  (call target {t + 1:#010x})")


if __name__ == "__main__":
    main()
