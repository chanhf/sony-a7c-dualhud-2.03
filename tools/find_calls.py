"""离线：确认 PLT 桩，并找出所有跳到某地址的 bl/b.w 调用点。

用法：
  python tools\\find_calls.py vu2 0x1859A4          # 列出所有 call 到 0x1859A4 的点
  python tools\\find_calls.py vu2 0x1859A4 --limit 40
"""
import os
import struct
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FILES = {"libobj": (os.path.join(ROOT, "fw", "libObj.so"), 0x1359148),
         "vu2": (os.path.join(ROOT, "fw", "viewUnified2.so"), 0xAE52D0)}

k = sys.argv[1].lower()
target = int(sys.argv[2], 0)
limit = 60
if "--limit" in sys.argv:
    limit = int(sys.argv[sys.argv.index("--limit") + 1])

path, text_size = FILES[k]
data = open(path, "rb").read()
text = data[:text_size]

print("=== ARM 模式看 0x%X 附近（判断是否 PLT 桩）===" % target)
md_a = Cs(CS_ARCH_ARM, CS_MODE_ARM)
for ins in md_a.disasm(data[target - 8:target + 24], target - 8):
    print("  0x%06X  %-8s %s" % (ins.address, ins.mnemonic, ins.op_str))

print("\n=== Thumb 扫描 .text，找 bl/b.w 目标 == 0x%X 或 0x%X ===" % (target, target | 1))
md_t = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
hits = []
step = 2
addr = 0
while addr < text_size - 4:
    # 只在可能是指令位置尝试解码，逐 2 字节滑窗太慢；按顺序反汇编
    chunk = text[addr:addr + 4]
    for ins in md_t.disasm(chunk, addr):
        if ins.mnemonic in ("bl", "blx", "b.w", "b"):
            try:
                t = int(ins.op_str.replace("#", ""), 16)
            except ValueError:
                continue
            if t in (target, target | 1):
                hits.append((ins.address, ins.mnemonic, ins.size))
        addr += ins.size
        break
    else:
        addr += step

print("命中 %d 处" % len(hits))
for a, m, sz in hits[:limit]:
    print("  0x%06X  %s" % (a, m))