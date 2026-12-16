"""离线：在记录尾部（tail）里搜元素 id，并打印节点上下文，帮助判断"数据绑定"节点。

用法：python tools\\tail_parse.py
"""
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import a7c_uxc_dual as U  # noqa: E402

uxc = U.UXC.read_bytes()
ELEMS = {"水平仪": 0x94C9CEA8, "直方图": 0x70B9EA19}


def words(chunk):
    n = len(chunk) // 4
    if n <= 0:
        return ""
    body = " ".join("%08X" % v for v in struct.unpack("<%dI" % n, chunk[:n * 4]))
    if len(chunk) % 4:
        body += "  [余 %s]" % chunk[n * 4:].hex()
    return body


for name, slot in (("页3(0x29)", U.SLOT_LEVEL), ("页2(0x2A)", U.SLOT_HIST)):
    rec, off = U.extract(uxc, slot)
    tbl, w_end, r_len, cnt, offs, ws, tail = U.parse(rec)
    print("\n===== %s  tail %d B =====" % (name, len(tail)))
    for k in range(0, len(tail), 16):
        chunk = tail[k:k + 16]
        print("  +%03X  %-47s  %s" % (k, chunk.hex(), words(chunk)))

    for label, eid in ELEMS.items():
        pat = struct.pack("<I", eid)
        hits, s = [], 0
        while True:
            k = tail.find(pat, s)
            if k < 0:
                break
            hits.append(k)
            s = k + 1
        print("  -- %s 元素 0x%08X: %s" % (label, eid, ["+0x%X" % h for h in hits] or "未出现"))
        for h in hits:
            lo = max(0, h - 0x10)
            print("     上下文 +0x%X: %s" % (lo, tail[lo:h + 0x10].hex()))