"""离线汇编 + 自检（照 menu-touch 仓库 check_payload.py 的做法：
keystone 汇编 → capstone 反汇编 → 查自跳 / 分支落点 / NEON / 尺寸 / 解码头）。

本机没有 ARM 工具链也能出真二进制，这正是这条流水线的价值。

用法：
  python asm_check.py ../src/probe_getresid.S --bin ../out/probe_getresid.bin
"""
import argparse
import re

import capstone
from keystone import Ks, KS_ARCH_ARM, KS_MODE_THUMB

CAVE_BASE = 0x0754F800
CAVE_LEN = 2048
DROP = (".syntax", ".thumb", ".text", ".global", ".type", ".size",
        ".arch", ".cpu", ".fpu", ".section")


def strip_comment(line):
    out, i = [], 0
    while i < len(line):
        c = line[i]
        if c == "@":
            break
        if c == "/" and i + 1 < len(line) and line[i + 1] == "/":
            break
        out.append(c)
        i += 1
    return "".join(out)


def assemble(path, base):
    lines = []
    for raw in open(path, encoding="utf-8"):
        line = strip_comment(raw).rstrip()
        if not line.strip():
            continue
        if line.strip().split()[0].lower() in DROP:
            continue
        lines.append(line)
    ks = Ks(KS_ARCH_ARM, KS_MODE_THUMB)
    enc, cnt = ks.asm("\n".join(lines), addr=base)
    return bytes(enc)


def check(code, base):
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
    md.detail = True          # 需要 operands 判断分支落点；未开 detail 会抛 CS_ERR_DETAIL
    insns = list(md.disasm(code, base))
    problems = []
    lo, hi = base, base + len(code)
    starts = {i.address for i in insns}
    neon = 0
    for ins in insns:
        m = ins.mnemonic.lower()
        if m.startswith("v") and m not in ("vpush", "vpop"):
            neon += 1
        if m in ("b", "bl", "cbz", "cbnz", "b.w") or m.startswith("b."):
            if ins.operands and ins.operands[0].type == capstone.arm.ARM_OP_IMM:
                t = ins.operands[0].imm
                if t == ins.address:
                    problems.append(f"self-jump at {ins.address:#010x}")
                elif not (lo <= t < hi):
                    problems.append(f"branch leaves stub {ins.address:#010x} -> {t:#010x}")
                elif t not in starts:
                    problems.append(f"branch lands mid-instruction {ins.address:#010x} -> {t:#010x}")
    covered = sum(i.size for i in insns)
    if covered != len(code):
        problems.append(f"decode gap {covered}/{len(code)}")
    if neon:
        problems.append(f"NEON {neon}")
    return insns, problems


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("src")
    ap.add_argument("--bin", default=None)
    ap.add_argument("--base", type=lambda s: int(s, 0), default=CAVE_BASE)
    args = ap.parse_args()

    code = assemble(args.src, args.base)
    print(f"{args.src}: {len(code)} B  (cave {CAVE_LEN}, 余 {CAVE_LEN - len(code)})")

    insns, problems = check(code, args.base)
    for ins in insns:
        print(f"  {ins.address:#010x}  {ins.bytes.hex():<10} {ins.mnemonic:<8} {ins.op_str}")

    mark = code.find((0xDEADBEEF).to_bytes(4, "little"))
    if mark >= 0:
        print(f"占位常量 0xDEADBEEF 位于 +0x{mark:x}")

    if len(code) > CAVE_LEN:
        problems.append("超出洞穴")
    print("---- verdict ----")
    if problems:
        for p in problems:
            print("FAIL:", p)
        return 1
    print("PASS: 无自跳 / 分支落点合法 / NEON 0 / 解码完整 / 尺寸可容")
    if args.bin:
        open(args.bin, "wb").write(code)
        print("wrote", args.bin)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
