"""离线：反汇编并带出原始字节（用于精确构造补丁）。

用法：python tools\\dis_bytes.py vu2 0x201640 0x60
"""
import os
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FILES = {"libobj": os.path.join(ROOT, "fw", "libObj.so"),
         "vu2": os.path.join(ROOT, "fw", "viewUnified2.so")}

k = sys.argv[1].lower()
off = int(sys.argv[2], 0)
n = int(sys.argv[3], 0) if len(sys.argv) > 3 else 0x40

data = open(FILES[k], "rb").read()
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
md.detail = False
print("%s  +0x%X  len 0x%X" % (os.path.basename(FILES[k]), off, n))
for ins in md.disasm(data[off:off + n], off):
    print("  +0x%06X  %-10s %-8s %s" % (ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str))