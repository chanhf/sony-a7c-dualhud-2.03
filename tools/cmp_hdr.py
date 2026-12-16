"""离线：对比 slot 0x29（水平仪页）与 0x2A（直方图页）的记录头与尾部。

用法：python tools\\cmp_hdr.py
"""
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import a7c_uxc_dual as U  # noqa: E402

uxc = U.UXC.read_bytes()
recs = {}
for name, slot in (("页3(0x29)", U.SLOT_LEVEL), ("页2(0x2A)", U.SLOT_HIST)):
    rec, off = U.extract(uxc, slot)
    recs[name] = rec
    print("%s len=%d file=0x%X" % (name, len(rec), off))

a, b = recs["页3(0x29)"], recs["页2(0x2A)"]

print("\n=== 记录头 0x00..0x38 ===")
print("页3: " + a[:0x38].hex())
print("页2: " + b[:0x38].hex())
for k in range(0, 0x38, 4):
    va, vb = struct.unpack_from("<I", a, k)[0], struct.unpack_from("<I", b, k)[0]
    flag = "" if va == vb else "   <-- 不同"
    print("  +0x%02X  %08X  %08X%s" % (k, va, vb, flag))

ta, tb = U.parse(a)[6], U.parse(b)[6]
print("\n=== 尾部 tail：页3 %d B，页2 %d B ===" % (len(ta), len(tb)))
n = min(len(ta), len(tb))
diff = [k for k in range(n) if ta[k] != tb[k]]
print("长度范围内差异字节数: %d" % len(diff))
print("页3 tail 前 0x40: " + ta[:0x40].hex())
print("页2 tail 前 0x40: " + tb[:0x40].hex())
for k in diff[:40]:
    print("  +0x%03X  页3 %02X  页2 %02X" % (k, ta[k], tb[k]))