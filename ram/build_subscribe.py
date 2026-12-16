"""汇编 probe_subscribe.S（洞穴4 = 0x01191D00）并自检。

挂载点 vu2 0x4FF92C（水平仪元素构造），替换头 8 字节为绝对跳转。
桩在复刻原 8 字节语义后，额外调用 subscribe(1)，再跳回 0x4FF934。
"""
import hashlib
import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
from asm_check import assemble, check  # noqa: E402

CAVE4_OFF = 0x01191D00
SITE_VU2 = 0x4FF92C
ORIG = bytes.fromhex("b0b500af054c0546")
SRC = os.path.join(ROOT, "src", "probe_subscribe.S")
OUT = os.path.join(ROOT, "out", "probe_subscribe.bin")


def main():
    code = assemble(SRC, CAVE4_OFF)
    insns, problems = check(code, CAVE4_OFF)
    print("桩长 %d B  md5 %s" % (len(code), hashlib.md5(code).hexdigest()))
    for ins in insns:
        print("  %#010x  %-10s %-8s %s" % (ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str))
    for ph in (0xDEAD0037, 0xDEAD0038):
        k = code.find(struct.pack("<I", ph))
        print("占位 %#010x @ +0x%X" % (ph, k))
        if k < 0:
            problems.append("占位 %#x 缺失" % ph)
    if code.find(struct.pack("<I", 0x00684906)) < 0:
        problems.append("原字面量 0x00684906 缺失")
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
