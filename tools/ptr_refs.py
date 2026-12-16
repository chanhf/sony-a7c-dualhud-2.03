"""在 .so 里找出某个 32 位值（函数地址，含 Thumb 位）出现在哪些地址/节。

用途：判断某个虚函数是不是通过 vtable（.data.rel.ro / .rodata）间接派发。
用法：
  python ptr_refs.py --elf fw/libObj.so --val 0x00861121
"""
import argparse
import struct

from elftools.elf.elffile import ELFFile


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--elf", required=True)
    ap.add_argument("--val", required=True)
    args = ap.parse_args()

    v = int(args.val, 0)
    needle = struct.pack("<I", v)
    data = open(args.elf, "rb").read()

    f = open(args.elf, "rb")
    elf = ELFFile(f)
    secs = sorted(((s["sh_addr"], s["sh_offset"], s["sh_size"], s.name) for s in elf.iter_sections()
                   if s["sh_addr"] and s["sh_type"] != "SHT_NOBITS"), key=lambda x: x[1])

    def sec_of(off):
        for addr, soff, size, name in secs:
            if soff <= off < soff + size:
                return name, addr + (off - soff)
        return "?", None

    hits = []
    pos = data.find(needle)
    while pos != -1:
        name, va = sec_of(pos)
        hits.append((va, name, off_desc(pos, elf)))
        pos = data.find(needle, pos + 1)
    print(f"{args.elf}: refs to {v:#010x} = {len(hits)}")
    for va, name, extra in hits[:60]:
        print(f"  {va if va is None else hex(va)}  [{name}]{extra}")


def off_desc(off, elf):
    return ""


if __name__ == "__main__":
    main()
