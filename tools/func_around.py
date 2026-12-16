"""从某个地址向上找所属函数入口（控制流可达性 + 序言检测），并列出该入口的调用者。

.text 内含字面池，线性反汇编会失步，故用 CFG 遍历而不是顺序扫描。
用法：python func_around.py --elf fw/viewUnified2.so --at 0x24F5EE
"""
import argparse
import struct

import capstone
from capstone.arm import ARM_OP_IMM
from elftools.elf.elffile import ELFFile


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--elf", required=True)
    ap.add_argument("--at", type=lambda s: int(s, 0), required=True)
    ap.add_argument("--back", type=lambda s: int(s, 0), default=0x6000)
    a = ap.parse_args()

    data = open(a.elf, "rb").read()
    elf = ELFFile(open(a.elf, "rb"))
    text = elf.get_section_by_name(".text")
    lo, hi, off = text["sh_addr"], text["sh_addr"] + text["sh_size"], text["sh_offset"]
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
    md.detail = True
    cache = {}

    def ins_at(x):
        if x in cache:
            return cache[x]
        r = next(md.disasm(data[off + (x - lo):off + (x - lo) + 4], x), None)
        cache[x] = r
        return r

    T = a.at

    def reaches(start):
        seen, stack, n = set(), [start], 0
        while stack and n < 8000:
            x = stack.pop()
            if x in seen or not (lo <= x < hi):
                continue
            seen.add(x)
            n += 1
            if x == T:
                return True
            i = ins_at(x)
            if i is None:
                continue
            m = i.mnemonic
            if m == "pop" and ("pc" in i.op_str):
                continue
            if m == "bx" and "lr" not in i.op_str and "pc" not in i.op_str:
                continue
            if m in ("b", "bl") or m.startswith("b.") or m in ("cbz", "cbnz"):
                for op in i.operands:
                    if op.type == ARM_OP_IMM:
                        stack.append(op.imm)
                if m in ("b", "bl"):
                    continue
            stack.append(x + i.size)
        return False

    cands = []
    for x in range(T - 2, max(lo, T - a.back), -2):
        hw = struct.unpack_from("<H", data, off + (x - lo))[0]
        is16 = (hw & 0xFE00) == 0xB400 and (hw & 0x100)
        is32 = hw == 0xE92D and (struct.unpack_from("<H", data, off + (x - lo) + 2)[0] & 0x4000)
        if is16 or is32:
            cands.append(x)
    hit = None
    for x in cands:
        if reaches(x):
            hit = x
            break
    print("含 %#x 的函数入口: %s" % (T, hex(hit) if hit else "未找到"))

    if hit:
        # 找调用者
        callers = []
        for x in range(lo, hi - 4, 2):
            i = ins_at(x)
            if i is None:
                continue
            if i.mnemonic in ("bl", "blx") and i.operands:
                op = i.operands[0]
                if op.type == ARM_OP_IMM and (op.imm & ~1) in (hit, T & ~1):
                    callers.append((x, i.mnemonic, op.imm))
        print("直接调用该入口的点: %d" % len(callers))
        for x, m, t in callers[:20]:
            print("   %#x %s -> %#x" % (x, m, t))


if __name__ == "__main__":
    main()
