"""PLT 调用图（按调用点即时解析桩）：桩 -> GOT 槽 -> 符号名。

A7C 2.03 的 .plt 混有 12B 与 20B 两种桩（后者带 `bx pc; nop` 互调用胶水），
所以不预先切成定长条目，而是从实际被 bl 命中的地址开始逐条解码。

用法：
  python pltscan.py --elf fw/viewUnified2.so --sym _ZN15ViewBaseProduct17UserGetLayoutModeEi
  python pltscan.py --elf fw/libObj.so            # 打印调用次数最多的符号
"""
import argparse
import struct
from collections import Counter

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB
from elftools.elf.elffile import ELFFile


def va_to_off(elf, va):
    for seg in elf.iter_segments():
        if seg["p_type"] != "PT_LOAD":
            continue
        if seg["p_vaddr"] <= va < seg["p_vaddr"] + seg["p_filesz"]:
            return seg["p_offset"] + (va - seg["p_vaddr"])
    return None


def read(elf, f, va, n):
    f.seek(va_to_off(elf, va))
    return f.read(n)


def stub_got(elf, f, addr):
    """从桩入口解码出它跳转的 GOT 槽地址。"""
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    code = read(elf, f, addr, 32)
    ip = None
    for insn in md.disasm(code, addr):
        m, o = insn.mnemonic, insn.op_str
        if m == "add" and o.startswith("ip, pc"):
            ip = insn.address + 8 + int(o.split("#")[-1], 0)
            continue
        if m == "add" and o.startswith("ip, ip") and ip is not None:
            ip += int(o.split("#")[-1], 0)
            continue
        if m == "ldr" and o.startswith("pc, [ip") and ip is not None:
            delta = 0
            if "#" in o:
                delta = int(o.split("#")[-1].rstrip("]!"), 0)
            return ip + delta
        if m in ("bx", "b", "nop", "mov", "movw"):
            continue
        break
    return None


def thumb_calls(blob, tbase, lo, hi):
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
        if kind == 0xD000:
            tgt = addr + 4 + imm32
            mn = "bl"
        else:
            tgt = ((addr + 4) & ~3) + imm32
            mn = "blx"
        if lo <= tgt < hi:
            out.append((addr, tgt, mn))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--elf", required=True)
    ap.add_argument("--sym", default=None)
    args = ap.parse_args()

    f = open(args.elf, "rb")
    elf = ELFFile(f)
    dyn = elf.get_section_by_name(".dynsym")
    slot_sym = {}
    for r in elf.get_section_by_name(".rel.plt").iter_relocations():
        s = dyn.get_symbol(r["r_info_sym"])
        if s is not None:
            slot_sym[r["r_offset"]] = s.name

    text = elf.get_section_by_name(".text")
    plt = elf.get_section_by_name(".plt")
    blob = read(elf, f, text["sh_addr"], text["sh_size"])
    calls = thumb_calls(blob, text["sh_addr"], plt["sh_addr"], plt["sh_addr"] + plt["sh_size"])
    print(f"{args.elf}: plt calls {len(calls)}, distinct stubs {len(set(t for _, t, _ in calls))}")

    cache = {}
    def sym_of(stub):
        if stub not in cache:
            got = stub_got(elf, f, stub)
            cache[stub] = slot_sym.get(got, f"?got={got:#x}" if got else "?unparsed")
        return cache[stub]

    syms = [(s["st_value"] & ~1, s.name) for s in dyn.iter_symbols()
            if s["st_info"]["type"] == "STT_FUNC" and s["st_value"]]
    syms.sort()

    if args.sym:
        sel = [(a, t, m) for a, t, m in calls if sym_of(t) == args.sym]
        print(f"calls to {args.sym}: {len(sel)}")
        for a, t, m in sel:
            enc = None
            for v, name in syms:
                if v <= a:
                    enc = (v, name)
                else:
                    break
            print(f"  {m} @ {a:#010x} -> stub {t:#010x}  ret={a + 4:#010x}  "
                  f"in {enc[1] if enc else '?'}+{(a - enc[0]) if enc else 0:#x}")
    else:
        c = Counter(sym_of(t) for _, t, _ in calls)
        for name, n in c.most_common(25):
            print(f"  {n:6d}  {name}")


if __name__ == "__main__":
    main()
