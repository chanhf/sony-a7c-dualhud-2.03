"""离线：反汇编 DualHud.mod 的 code 区（钩子体 0x000 / on 体 0x100）。只读本地文件。

用法：python tools\\dis_code.py [起点hex] [长度hex]
"""
import os
import struct
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MOD = os.path.join(ROOT, "build", "DualHud.mod")

mod = open(MOD, "rb").read()
nhook = struct.unpack_from("<I", mod, 0x40)[0]
code_off = 0x44 + 40 * nhook
code_size = struct.unpack_from("<I", mod, 0x2C)[0]
code = mod[code_off:code_off + code_size]
on = struct.unpack_from("<I", mod, 0x38)[0]
print("code_size=%d  on=0x%X  off=0x%X  hooks=%d" % (code_size, on, struct.unpack_from("<I", mod, 0x3C)[0], nhook))
for i in range(nhook):
    t, ps, fx, pad, orig, tmpl = struct.unpack_from("<IBB2s16s16s", mod, 0x44 + 40 * i)
    print("  H%d target=0x%08X patch=%d fixup=%d orig=%s tmpl=%s"
          % (i, t, ps, fx, orig[:ps].hex(), tmpl[:ps].hex()))

BASE = 0x059FA000  # 本次运行 core 给的加载地址；仅用于打印，不改编码
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)


def show(off, n, tag):
    print("\n--- %s  code+0x%03X ---" % (tag, off))
    for ins in md.disasm(code[off:off + n], BASE + off):
        print("  %08X  %-8s %s" % (ins.address, ins.mnemonic, ins.op_str))


a = int(sys.argv[1], 16) if len(sys.argv) > 1 else 0x000
n = int(sys.argv[2], 16) if len(sys.argv) > 2 else 0x80
show(a, n, "argv")