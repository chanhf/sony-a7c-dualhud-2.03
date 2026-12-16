"""打印 .data.rel.ro 指针表，并把 .text 指针还原成「返回常量」的 thunk。

用法：python vtable_dump.py --elf fw/viewUnified2.so --at 0xb123d0 --len 0x1a0
"""
import argparse
import struct

from elftools.elf.elffile import ELFFile

THUNK = bytes.fromhex("80b500af004880bd")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--elf", required=True)
    ap.add_argument("--at", required=True)
    ap.add_argument("--len", type=lambda s: int(s, 0), default=0x200)
    args = ap.parse_args()

    with open(args.elf, "rb") as fh:
        elf = ELFFile(fh)
        secs = [(s["sh_addr"], s["sh_offset"], s["sh_size"], s.name)
                for s in elf.iter_sections() if s["sh_addr"]]
        text = elf.get_section_by_name(".text")
        tlo, thi = text["sh_addr"], text["sh_addr"] + text["sh_size"]
    data = open(args.elf, "rb").read()
    print(f"== {args.elf}: sections with addr = {len(secs)}")

    def off_of(va):
        for addr, soff, size, _ in secs:
            if addr <= va < addr + size:
                return soff + (va - addr)
        return None

    base = int(args.at, 0)
    for i in range(0, args.len, 4):
        va = base + i
        off = off_of(va)
        if off is None:
            print(f"  {va:#010x}: <unmapped>")
            continue
        val = struct.unpack_from("<I", data, off)[0]
        note = ""
        if tlo <= (val & ~1) < thi:
            toff = off_of(val & ~1)
            if data[toff:toff + 8] == THUNK:
                c = struct.unpack_from("<I", data, toff + 8)[0]
                note = f"   -> const thunk {val:#010x} = {c:#010x} (slot {c & 0xFF:#04x})"
            else:
                note = f"   -> text {val:#010x}"
        print(f"  {va:#010x}: {val:#010x}{note}")


if __name__ == "__main__":
    main()
