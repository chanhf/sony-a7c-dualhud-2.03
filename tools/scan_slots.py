"""离线：枚举 uxc 全部 slot，找出同时含"水平仪元素"和"直方图元素"的记录。

判断依据：块 +4 是母版 id，末 4 字节（或块内）出现元素 id。
用法：python tools\\scan_slots.py
"""
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import a7c_uxc_dual as U  # noqa: E402

LVL = struct.pack("<I", 0x94C9CEA8)
HIS = struct.pack("<I", 0x70B9EA19)

uxc = U.UXC.read_bytes()
cnt = uxc[0x0C]
print("slot_cnt = %d" % cnt)

rows = []
for slot in range(cnt):
    try:
        rec, off = U.extract(uxc, slot)
    except Exception as e:
        continue
    try:
        tbl, w_end, r_len, cntw, offs, ws, tail = U.parse(rec)
    except Exception as e:
        rows.append((slot, off, len(rec), -1, "-", "-", "解析失败:%s" % e))
        continue
    has_l = sum(1 for w in ws if LVL in w)
    has_h = sum(1 for w in ws if HIS in w)
    rows.append((slot, off, len(rec), cntw, has_l, has_h, ""))

print("%-6s %-9s %-8s %-5s %-7s %-7s" % ("slot", "file", "len", "cnt", "level", "hist"))
for slot, off, ln, n, l, h, note in rows:
    flag = "  <<< 两者都有" if (isinstance(l, int) and l > 0 and isinstance(h, int) and h > 0) else ""
    print("%-6s 0x%-7X %-8d %-5s %-7s %-7s%s%s" %
          (hex(slot), off, ln, n, l, h, note, flag))