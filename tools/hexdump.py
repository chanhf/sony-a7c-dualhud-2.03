"""离线：十六进制 + 4 字节字视图。

用法：python tools\\hexdump.py vu2 0x1AEA80 0x40
"""
import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FILES = {"vu2": os.path.join(ROOT, "fw", "viewUnified2.so"),
         "libobj": os.path.join(ROOT, "fw", "libObj.so")}

name = sys.argv[1].lower()
off = int(sys.argv[2], 0)
n = int(sys.argv[3], 0) if len(sys.argv) > 3 else 0x40
data = open(FILES[name], "rb").read()
print("%s  0x%X +0x%X" % (os.path.basename(FILES[name]), off, n))
for k in range(0, n, 16):
    chunk = data[off + k:off + k + 16]
    words = " ".join("%08X" % v for v in struct.unpack("<%dI" % (len(chunk) // 4), chunk))
    print("  +%04X  %-47s  %s" % (k, chunk.hex(), words))