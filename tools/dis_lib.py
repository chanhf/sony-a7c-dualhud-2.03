"""离线：按模块内相对地址反汇编 libObj.so / viewUnified2.so。只读本地文件。

用法：python tools\\dis_lib.py libObj 0x1859A4 0x40
      python tools\\dis_lib.py vu2 0x1B5FA8 0x60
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
print("%s  文件偏移 0x%X  长 0x%X" % (os.path.basename(FILES[k]), off, n))
for ins in md.disasm(data[off:off + n], off):
    print("  +0x%06X  %-8s %s" % (ins.address, ins.mnemonic, ins.op_str))