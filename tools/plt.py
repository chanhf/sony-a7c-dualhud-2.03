"""离线：解析 libObj.so / viewUnified2.so 的 PLT 桩（ARM 态），得到 GOT 槽与真实目标。

桩形态：
    add  ip, pc, #imm      ; E28FCxxx
    add  ip, ip, #imm      ; E28CCxxx
    ldr  pc, [ip, #imm]!   ; E5BCFxxx
用法：python tools\\plt.py vu2 0x1859A4 0x188BE8 ...
（传入偏移附近会被自动对齐到 E28FCxxx 起始处）
"""
import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FILES = {"libobj": (os.path.join(ROOT, "fw", "libObj.so"), 0x05D00000),
         "vu2": (os.path.join(ROOT, "fw", "viewUnified2.so"), 0x155E6000)}

k = sys.argv[1].lower()
path, base = FILES[k]
d = open(path, "rb").read()


def imm12(w):
    rot = ((w >> 8) & 0xF) * 2
    v = w & 0xFF
    if rot:
        v = ((v >> rot) | (v << (32 - rot))) & 0xFFFFFFFF
    return v


def find_stub(off):
    for delta in (0, 2, 4, 6, 8):
        o = off + delta
        w = struct.unpack_from("<I", d, o)[0]
        if (w & 0xFFFF0000) == 0xE28F0000:
            return o
    return None


for a in sys.argv[2:]:
    off = int(a, 0)
    s = find_stub(off)
    if s is None:
        print("0x%08X  不是可识别的 PLT 桩" % off)
        continue
    w0, w1, w2 = struct.unpack_from("<3I", d, s)
    t1 = s + 8 + imm12(w0)
    t2 = t1 + imm12(w1)
    slot = t2 + imm12(w2)
    tgt = struct.unpack_from("<I", d, slot)[0]
    print("桩 0x%08X -> GOT 0x%08X = 0x%08X  (相对 0x%08X)" %
          (s, slot, tgt, (tgt - base) & 0xFFFFFFFF))