"""列出直接 bl/blx 到某个函数地址的调用点（同模块内调用，不经 PLT）。

用法：
  python direct_calls.py --elf fw/libObj.so --func 0x005eece7
"""
import argparse

from elftools.elf.elffile import ELFFile


def va_to_off(elf, va):
    for seg in elf.iter_segments():
        if seg["p_type"] != "PT_LOAD":
            continue
        if seg["p_vaddr"] <= va < seg["p_vaddr"] + seg["p_filesz"]:
            return seg["p_offset"] + (va - seg["p_vaddr"])
    return None


def thumb_bl_targets(blob, tbase):
    out = []
    for i in range(0, len(blob) - 4, 2):
        hw1 = blob[i] | (blob[i + 1] << 8)
        if (hw1 & 0xF800) != 0xF000:
            continue
        hw2 = blob[i + 2] | (blob[i + 3] << 8)
        kind = hw2 & 0xD000
        if kind not in (0xD000, 0xC000):
            continue
        s = (hw1 >> 10) & 1
        imm10 = hw1 & 0x3FF
        j1 = (hw2 >> 13) & 1
        j2 = (hw2 >> 11) & 1
        imm11 = hw2 & 0x7FF
        i1 = (~(j1 ^ s)) & 1
        i2 = (~(j2 ^ s)) & 1
        imm32 = (s << 24) | (i1 << 23) | (i2 << 22) | (imm10 << 12) | (imm11 << 1)
        if imm32 & (1 << 24):
            imm32 -= 1 << 25
        addr = tbase + i
        tgt = addr + 4 + imm32 if kind == 0xD000 else ((addr + 4) & ~3) + imm32
        out.append((addr, tgt))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--elf", required=True)
    ap.add_argument("--func", required=True)
    args = ap.parse_args()

    target = int(args.func, 0) & ~1
    f = open(args.elf, "rb")
    elf = ELFFile(f)
    text = elf.get_section_by_name(".text")
    f.seek(text["sh_offset"])
    blob = f.read(text["sh_size"])
    tbase = text["sh_addr"]

    syms = sorted((s["st_value"] & ~1, s.name) for s in elf.get_section_by_name(".dynsym").iter_symbols()
                  if s["st_info"]["type"] == "STT_FUNC" and s["st_value"])

    hits = [(a, t) for a, t in thumb_bl_targets(blob, tbase) if t == target]
    print(f"{args.elf}: direct calls to {target:#010x} = {len(hits)}")
    for a, _ in hits:
        enc = None
        for v, name in syms:
            if v <= a:
                enc = (v, name)
            else:
                break
        print(f"  bl @ {a:#010x} ret={a + 4:#010x} in {enc[1] if enc else '?'}+{(a - enc[0]) if enc else 0:#x}")


if __name__ == "__main__":
    main()
