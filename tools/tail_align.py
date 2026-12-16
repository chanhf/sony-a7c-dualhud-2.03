"""按控件 id 对齐两条记录的尾部字节流，找出共同控件上“随页面不同而变化”的字节。

用途：定位“可见性 / 显示模式”这类标志位。只读，不改任何文件。
"""
import struct
import pathlib

u = pathlib.Path(r"D:\fw203\level_histo\a7c-dualhud\fw\viewStlrec.uxc").read_bytes()
cnt = u[0x0C]
base = 0x10 + cnt * 2 + 6


def rec_off(slot):
    return base + struct.unpack_from("<H", u, 0x10 + slot * 2)[0] * 4


def rec(slot):
    off = rec_off(slot)
    tbl = off + struct.unpack_from("<I", u, off + 0x18)[0]
    r_len = struct.unpack_from("<I", u, off + 0x20)[0]
    n = u[tbl]
    ids = []
    for o in struct.unpack_from("<%dH" % n, u, tbl + 1):
        ids.append(struct.unpack_from("<I", u, tbl + o + 4)[0])
    tail_start = tbl + 81
    tail_end = off + r_len
    return dict(off=off, tbl=tbl, r_len=r_len, ids=ids, tail=u[tail_start:tail_end])


A = rec(0x2A)   # LCD 直方图页
B = rec(0x29)   # LCD 水平仪页
print("0x2a tail %d B, 0x29 tail %d B" % (len(A["tail"]), len(B["tail"])))


def positions(tail, wid):
    pat = struct.pack("<I", wid)
    out = []
    i = tail.find(pat)
    while i >= 0:
        out.append(i)
        i = tail.find(pat, i + 1)
    return out


shared = [w for w in A["ids"] if w in set(B["ids"])]
print("共同控件 %d 个" % len(shared))
diff_report = []
for w in shared:
    pa = positions(A["tail"], w)
    pb = positions(B["tail"], w)
    if not pa or not pb:
        continue
    ctxa = A["tail"][pa[-1]:pa[-1] + 20]
    ctxb = B["tail"][pb[-1]:pb[-1] + 20]
    if ctxa != ctxb:
        diff_report.append((w, ctxa, ctxb))

print("尾部上下文不同的共同控件 %d 个：" % len(diff_report))
for w, ca, cb in diff_report[:25]:
    print("  id=0x%08X" % w)
    print("    0x2a: %s" % ca.hex(" "))
    print("    0x29: %s" % cb.hex(" "))
