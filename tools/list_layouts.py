"""枚举一个 .so 里所有「返回布局资源 id」的 thunk，得到固件认识的版式清单。

thunk 形态：80 b5 00 af 00 48 80 bd <u32>
用法：python list_layouts.py --elf fw/viewUnified2.so
"""
import argparse
import struct

from elftools.elf.elffile import ELFFile

THUNK = bytes.fromhex("80b500af004880bd")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--elf", required=True)
    args = ap.parse_args()

    data = open(args.elf, "rb").read()
    with open(args.elf, "rb") as fh:
        elf = ELFFile(fh)
        secs = [(s["sh_addr"], s["sh_offset"], s["sh_size"]) for s in elf.iter_sections()
                if s["sh_addr"] and s["sh_type"] != "SHT_NOBITS"]

    def va_of(off):
        for addr, soff, size in secs:
            if soff <= off < soff + size:
                return addr + (off - soff)
        return None

    found = {}
    pos = data.find(THUNK)
    while pos != -1:
        val = struct.unpack_from("<I", data, pos + 8)[0]
        if 0x02000000 <= val < 0x02100000:
            va = va_of(pos)
            found.setdefault(val, []).append(va)
        pos = data.find(THUNK, pos + 1)

    print(f"{args.elf}: layout-id thunks = {sum(len(v) for v in found.values())}, distinct ids = {len(found)}")
    for val in sorted(found):
        print(f"  {val:#010x}  slot {val & 0xFF:#04x}  x{len(found[val])}  "
              + " ".join(f"{v:#010x}" for v in found[val]))


if __name__ == "__main__":
    main()
