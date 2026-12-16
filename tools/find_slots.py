"""在 A7C 2.03 的 .so 中定位「函数指针槽 + 调用点」。

两种槽：
  * .rel.plt / R_ARM_JUMP_SLOT：PLT 的 GOT 表项，名字来自符号表（精确）
  * .rel.dyn / R_ARM_RELATIVE：数据槽里直接放函数地址（vtable / 函数表）

用法：
  python find_slots.py --elf fw/viewUnified2.so --func 0x0049d96d --label UserGetLayoutMode
  python find_slots.py --elf fw/libObj.so --func 0x00861121 --sym _ZNK5libra9RecordPtr8getResIDEv
  python find_slots.py --elf fw/viewUnified2.so --disasm 0x0049d96d --len 48
"""
import argparse
import struct

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from capstone.arm import ARM_OP_REG, ARM_OP_MEM
from elftools.elf.elffile import ELFFile

R_ARM_RELATIVE = 23
R_ARM_JUMP_SLOT = 22


def load(path):
    f = open(path, "rb")
    return f, ELFFile(f)


def va_to_off(elf, va):
    for seg in elf.iter_segments():
        if seg["p_type"] != "PT_LOAD":
            continue
        start = seg["p_vaddr"]
        if start <= va < start + seg["p_filesz"]:
            return seg["p_offset"] + (va - start)
    return None


def read_u32(f, elf, va):
    off = va_to_off(elf, va)
    if off is None:
        return None
    f.seek(off)
    return struct.unpack("<I", f.read(4))[0]


def dynsym_addr(elf, name):
    for secname in (".dynsym",):
        sec = elf.get_section_by_name(secname)
        if not sec:
            continue
        for s in sec.iter_symbols():
            if s.name == name and s["st_value"]:
                return s["st_value"], s["st_size"]
    return None, None


def slot_by_symbol(f, elf, target_name):
    """PLT GOT 槽：符号名精确匹配。"""
    dyn = elf.get_section_by_name(".dynsym")
    out = []
    for secname in (".rel.plt", ".rel.dyn"):
        sec = elf.get_section_by_name(secname)
        if sec is None:
            continue
        for rel in sec.iter_relocations():
            sym = dyn.get_symbol(rel["r_info_sym"]) if dyn else None
            if sym is not None and sym.name == target_name:
                out.append((rel["r_offset"], secname, rel["r_info_type"]))
    return out


def slot_by_value(f, elf, target):
    out = []
    for secname in (".rel.dyn", ".rel.plt"):
        sec = elf.get_section_by_name(secname)
        if sec is None:
            continue
        for rel in sec.iter_relocations():
            if rel["r_info_type"] not in (R_ARM_RELATIVE,):
                continue
            va = rel["r_offset"]
            val = read_u32(f, elf, va)
            if val is not None and (val & ~1) == (target & ~1):
                out.append((va, secname, val))
    return out


def text_blob(elf, f):
    text = elf.get_section_by_name(".text")
    f.seek(text["sh_offset"])
    return text["sh_addr"], f.read(text["sh_size"])


def find_call_sites(base, blob, slot_va, span=0x120):
    needle = struct.pack("<I", slot_va)
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    hits = []
    pos = blob.find(needle)
    while pos != -1:
        lit_va = base + pos
        lit_addr = (lit_va + 4) & ~3
        start = max(0, pos - span)
        code = blob[start:pos + 8]
        reg = None
        for insn in md.disasm(code, base + start):
            if insn.address >= lit_va:
                break
            if insn.mnemonic.startswith("ldr") and len(insn.operands) == 2:
                dst, mem = insn.operands
                if mem.type == ARM_OP_MEM and mem.mem.base == 0 and dst.type == ARM_OP_REG:
                    if mem.mem.disp == lit_addr:
                        reg = insn.reg_name(dst.reg)
        if reg:
            for insn in md.disasm(blob[pos:pos + 0x60], lit_va):
                if insn.mnemonic in ("blx", "bx", "bl") and insn.op_str == reg:
                    hits.append((insn.address, lit_va, reg))
                    break
        pos = blob.find(needle, pos + 4)
    return hits


def disasm(elf, f, va, n):
    off = va_to_off(elf, va)
    f.seek(off)
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    start = va & ~1
    for insn in md.disasm(f.read(n), start):
        print(f"     {insn.address:#010x}  {insn.bytes.hex():<10} {insn.mnemonic:<8} {insn.op_str}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--elf", required=True)
    ap.add_argument("--func", default=None)
    ap.add_argument("--sym", default=None)
    ap.add_argument("--label", default="")
    ap.add_argument("--disasm", default=None)
    ap.add_argument("--len", type=lambda s: int(s, 0), default=48)
    args = ap.parse_args()

    f, elf = load(args.elf)
    print(f"== {args.label or args.func or args.sym}   {args.elf}")

    if args.disasm:
        disasm(elf, f, int(args.disasm, 0), args.len)
        return

    addr, size = (None, None)
    if args.sym:
        addr, size = dynsym_addr(elf, args.sym)
        if addr is None:
            print("   ! symbol not found")
            return
    target = int(args.func, 0) if args.func else addr
    print(f"   target {target:#010x}  size={size}  thumb={bool(target & 1)}")

    named = slot_by_symbol(f, elf, args.sym) if args.sym else []
    print(f"   PLT/GOT slots by symbol name: {len(named)}")
    for va, sec, typ in named:
        print(f"     slot {va:#010x}  type={typ}  [{sec}]  now={read_u32(f, elf, va):#010x}")

    byval = slot_by_value(f, elf, target)
    print(f"   data slots holding the address: {len(byval)}")
    for va, sec, val in byval:
        print(f"     slot {va:#010x} -> {val:#010x}  [{sec}]")

    base, blob = text_blob(elf, f)
    for va, _, _ in named + byval:
        hits = find_call_sites(base, blob, va)
        print(f"   slot {va:#010x}: call sites={len(hits)}")
        for addr_c, lit_va, reg in hits:
            print(f"     blx {reg} @ {addr_c:#010x}  -> lr/return {addr_c + 4:#010x}")


if __name__ == "__main__":
    main()
