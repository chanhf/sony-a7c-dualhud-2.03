"""汇编 probe_histctor.S（洞穴3 = 0x01191C00），自检后写出 out/probe_histctor.bin。

挂载点：vu2 0x4FF830（直方图元素构造函数），原头 8 字节 b0b500af054c0546。
用 8 字节绝对跳转替换，桩复刻这 8 字节后跳回 0x4FF838。
"""
import hashlib
import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
from asm_check import assemble, check  # noqa: E402

CAVE3_OFF = 0x01191C00
SITE_VU2 = 0x4FF830
ORIG = bytes.fromhex("b0b500af054c0546")
SRC = os.path.join(ROOT, "src", "probe_histctor.S")
OUT = os.path.join(ROOT, "out", "probe_histctor.bin")


def main():
    code = assemble(SRC, CAVE3_OFF)
    insns, problems = check(code, CAVE3_OFF)
    print("桩长 %d B  md5 %s" % (len(code), hashlib.md5(code).hexdigest()))
    for ins in insns:
        print("  %#010x  %-10s %-8s %s" % (ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str))

    for ph in (0xDEAD0027, 0xDEAD0028):
        k = code.find(struct.pack("<I", ph))
        print("占位 %#010x @ +0x%X" % (ph, k))
        if k < 0:
            problems.append("占位 %#x 缺失" % ph)
    if code.find(struct.pack("<I", 0x00684A02)) < 0:
        problems.append("原字面量 0x00684A02 缺失")
    if len(code) > 0x80:
        problems.append("桩超出 0x80 预算")
    assert len(ORIG) == 8 and SITE_VU2 % 4 == 0

    if problems:
        for p in problems:
            print("FAIL:", p)
        return 1
    open(OUT, "wb").write(code)
    print("PASS 写出", OUT, len(code), "B")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
