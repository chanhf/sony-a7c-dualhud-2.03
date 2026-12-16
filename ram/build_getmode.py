"""汇编 probe_getmode.S（洞穴 2 = 0x01191B00），自检后写出 out/probe_getmode.bin。

同时生成 GetMode 入口的 8 字节绝对跳转补丁模板：
    ldr pc,[pc,#0]  (df f8 00 f0) + 4 字节目标地址（bit0=1 表示 Thumb）
GetMode 原函数正好 8 字节（80b5 00af c068 80bd），替换后不触碰紧邻的 GetOldMode。

本桩不含任何离开自身的分支（无 bl/b），返回值与原函数一致。
"""
import hashlib
import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
from asm_check import assemble, check  # noqa: E402

CAVE2_OFF = 0x01191B00
SITE_OFF = 0x15D3E0
ORIG = bytes.fromhex("80b500afc06880bd")
SRC = os.path.join(ROOT, "src", "probe_getmode.S")
OUT = os.path.join(ROOT, "out", "probe_getmode.bin")


def main():
    code = assemble(SRC, CAVE2_OFF)
    insns, problems = check(code, CAVE2_OFF)
    print("桩长 %d B  md5 %s" % (len(code), hashlib.md5(code).hexdigest()))
    for ins in insns:
        print("  %#010x  %-10s %-8s %s" % (ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str))

    mark = code.find(struct.pack("<I", 0xDEAD0017))
    print("占位 0xDEAD0017 @ +0x%X" % mark)
    if mark < 0:
        problems.append("占位缺失")
    if len(code) > 0x100:
        problems.append("桩超出 0x100 预算")

    # 绝对跳转补丁模板（目标地址 install 时填）
    tmpl = bytes.fromhex("dff800f0") + struct.pack("<I", 0xDEAD00C2)
    print("补丁模板 8 B: %s  (后 4 字节为占位目标)" % tmpl.hex())
    assert len(ORIG) == 8 and len(tmpl) == 8
    assert SITE_OFF % 4 == 0, "GetMode 入口须 4 字节对齐，literal 取值才正确"

    if problems:
        for p in problems:
            print("FAIL:", p)
        return 1
    open(OUT, "wb").write(code)
    open(os.path.join(ROOT, "out", "getmode_patch_tmpl.bin"), "wb").write(tmpl)
    print("PASS  写出", OUT, len(code), "B")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
