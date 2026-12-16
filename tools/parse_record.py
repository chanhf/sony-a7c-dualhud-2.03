import struct, sys, hashlib

UXC = r"fw\viewStlrec.uxc"

def rec(uxc, slot, prefix_off=None):
    cnt = uxc[0x0C]
    dir_end = 0x10 + cnt * 2
    base = dir_end + 6
    val = struct.unpack_from("<H", uxc, 0x10 + slot * 2)[0]
    off = base + val * 4
    total = struct.unpack_from("<I", uxc, off + 0x20)[0]
    return off, uxc[off:off + total]

def parse(r):
    tbl = struct.unpack_from("<I", r, 0x18)[0]
    w_end = struct.unpack_from("<I", r, 0x1C)[0]
    r_len = struct.unpack_from("<I", r, 0x20)[0]
    cnt = r[tbl]
    offs = list(struct.unpack_from("<%dH" % cnt, r, tbl + 1))
    starts = [tbl + o for o in offs] + [w_end]
    ws = [r[starts[i]:starts[i + 1]] for i in range(cnt)]
    return tbl, w_end, r_len, ws

def show(slot):
    off, r = rec(open(UXC, "rb").read(), slot)
    tbl, w_end, r_len, ws = parse(r)
    print("slot %#x  文件偏移 %#x  r_len=%d  tbl=%#x  w_end=%#x  控件 %d 个" % (slot, off, r_len, tbl, w_end, len(ws)))
    out = []
    for i, w in enumerate(ws):
        wid = struct.unpack_from("<I", w, 4)[0] if len(w) >= 8 else 0
        fam = struct.unpack_from("<I", w, 8)[0] if len(w) >= 12 else 0
        out.append((len(w), wid, fam, w))
        print("  [%2d] len=%3d id=%#010x fam=%#010x" % (i, len(w), wid, fam))
    return out

a = show(0x29)
print()
b = show(0x2A)
print()
ia = {x[1] for x in a}
ib = {x[1] for x in b}
print("0x2a 独有的控件 id:", [hex(x) for x in ib - ia])
print("0x29 独有的控件 id:", [hex(x) for x in ia - ib])
