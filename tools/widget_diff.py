"""按上游 gen_dual_hud_payload.py 的 RecordPtr 文法解析，逐个控件比较两个槽。

文法（照上游 _parse_record_ptr）：
  rec[0x18] = tbl(相对记录起点)   rec[0x1C] = w_end   rec[0x20]/[0x24] = r_len
  rec[tbl] = 控件数 n；rec[tbl+1 .. tbl+1+2n) = n 个 u16 偏移（相对 tbl）
  控件 i = rec[tbl+off_i : tbl+off_{i+1}]，最后一个到 w_end
  tail = rec[w_end:r_len]
"""
import struct
import pathlib
import sys

UXC = pathlib.Path(r"D:\fw203\level_histo\a7c-dualhud\fw\viewStlrec.uxc")
u = UXC.read_bytes()
cnt = u[0x0C]
base = 0x10 + cnt * 2 + 6


def slot_rec(slot):
    val = struct.unpack_from("<H", u, 0x10 + slot * 2)[0]
    off = base + val * 4
    return off, u[off:off + struct.unpack_from("<I", u, off + 0x20)[0]]


def parse(rec):
    tbl, w_end, r_len = struct.unpack_from("<III", rec, 0x18)
    tbl_abs = tbl
    n = rec[tbl_abs]
    offs = list(struct.unpack_from("<%dH" % n, rec, tbl_abs + 1))
    starts = [tbl_abs + o for o in offs] + [w_end]
    ws = []
    for i in range(n):
        ws.append(bytes(rec[starts[i]:starts[i + 1]]))
    return tbl_abs, w_end, r_len, ws, bytes(rec[w_end:r_len])


def wid(w):
    return struct.unpack_from("<I", w, 4)[0] if len(w) >= 8 else None


A_off, A = slot_rec(0x2A)
B_off, B = slot_rec(0x29)
tA, weA, rlA, wA, tailA = parse(A)
tB, weB, rlB, wB, tailB = parse(B)
print("0x2a off=0x%X tbl=0x%X w_end=0x%X r_len=%d n=%d" % (A_off, tA, weA, rlA, len(wA)))
print("0x29 off=0x%X tbl=0x%X w_end=0x%X r_len=%d n=%d" % (B_off, tB, weB, rlB, len(wB)))

mapA = {wid(w): w for w in wA}
mapB = {wid(w): w for w in wB}
same = diff = 0
print("\n共同 id 中内容不同的控件：")
for k in mapA:
    if k in mapB:
        if mapA[k] == mapB[k]:
            same += 1
        else:
            diff += 1
            wa, wb = mapA[k], mapB[k]
            print("  id=0x%08X  len 0x2a=%d 0x29=%d" % (k, len(wa), len(wb)))
            print("     0x2a: %s" % wa.hex(" "))
            print("     0x29: %s" % wb.hex(" "))
print("相同 %d 个，不同 %d 个" % (same, diff))
print("\n仅 0x2a 有：", ["0x%08X(%dB)" % (k, len(mapA[k])) for k in mapA if k not in mapB])
print("仅 0x29 有：", ["0x%08X(%dB)" % (k, len(mapB[k])) for k in mapB if k not in mapA])
print("\ntail 长度 0x2a=%d 0x29=%d，相同=%s" % (len(tailA), len(tailB), tailA == tailB))
