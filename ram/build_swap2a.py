"""汇编 probe_swap2a.S（按真实洞穴基址 0x011919D2），自检后写出 out/probe_swap2a.bin。

允许且只允许一处「分支离开桩」：bl 0x00610648（调用 libObj 里的真函数）。
其余检查与 tools/asm_check.py 一致。
"""
import hashlib
import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))

from asm_check import assemble, check  # noqa: E402

BASE = 0x011919D2
SRC = os.path.join(ROOT, "src", "probe_swap2a.S")
OUT = os.path.join(ROOT, "out", "probe_swap2a.bin")
ALLOWED_TARGET = 0x00610648


def main():
    code = assemble(SRC, BASE)
    insns, problems = check(code, BASE)
    hard = []
    for p in problems:
        if p.startswith("branch leaves stub") and p.endswith("0x00610648"):
            continue
        hard.append(p)
    print("长度 %d B  md5 %s" % (len(code), hashlib.md5(code).hexdigest()))
    for ins in insns[:14]:
        print("  %#010x  %-10s %s %s" % (ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str))
    mark_b = code.find(struct.pack("<I", 0xDEAD000B))
    mark_s = code.find(struct.pack("<I", 0xDEAD0007))
    print("占位 0xDEAD000B @ +0x%X  0xDEAD0007 @ +0x%X" % (mark_b, mark_s))
    print("常量 0x0200802A 出现 %d 次" % code.count(struct.pack("<I", 0x0200802A)))
    if hard:
        for p in hard:
            print("FAIL:", p)
        return 1
    if mark_b < 0 or mark_s < 0:
        print("FAIL: 占位缺失")
        return 1
    open(OUT, "wb").write(code)
    print("wrote", OUT, len(code), "B")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
