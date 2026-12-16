"""离线：把一块数据按 4 字节指针表解析，逐项打印目标地址和头几条指令。

用法：python tools\\dump_table.py 0xB325D0 0x50 [--mod vu2]
"""
import os
import struct
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODS = {"vu2": os.path.join(ROOT, "fw", "viewUnified2.so"),
        "libobj": os.path.join(ROOT, "fw", "libObj.so")}

args = [x for x in sys.argv[1:] if not x.startswith("--") and x != "vu2" and x != "libobj"]
name = sys.argv[sys.argv.index("--mod") + 1] if "--mod" in sys.argv else "vu2"
start = int(args[0], 0)
n = int(args[1], 0)

data = open(MODS[name], "rb").read()
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
print("%s  表 0x%X 起 %d B" % (os.path.basename(MODS[name]), start, n))
for k in range(0, n, 4):
    off = start + k
    v = struct.unpack_from("<I", data, off)[0]
    note = ""
    if 0 < v < len(data):
        ins = list(md.disasm(data[v & ~1:v & ~1 | 0], 0))  # 占位，下面重算
        ins = list(md.disasm(data[(v & ~1):(v & ~1) + 8], v & ~1))
        if ins:
            note = " ; ".join("%s %s" % (i.mnemonic, i.op_str) for i in ins[:2])
        else:
            note = "（不是 Thumb 代码）"
    elif v == 0:
        note = "NULL"
    print("  +0x%03X  0x%08X  %s" % (k, v, note))