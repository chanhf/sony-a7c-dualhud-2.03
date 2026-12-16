"""比对：原生水平仪控件(0x29 页) vs 我们在 0x2a 页借用的母版 0x99AD7B65。

目的：找出"除元素 id 之外"还有什么字段决定控件能拿到姿态数据。
"""
import pathlib
import struct

ROOT = pathlib.Path(r"D:\fw203\level_histo\a7c-dualhud")
u = (ROOT / "fw" / "viewStlrec.uxc").read_bytes()
cnt = u[0x0C]
base = 0x10 + cnt * 2 + 6


def load(slot):
    val = struct.unpack_from("<H", u, 0x10 + slot * 2)[0]
    off = base + val * 4
    rlen = struct.unpack_from("<I", u, off + 0x20)[0]
    return off, u[off:off + rlen]


def ctrls(r):
    tbl, wend, rl = struct.unpack_from("<III", r, 0x18)
    n = r[tbl]
    offs = list(struct.unpack_from("<%dH" % n, r, tbl + 1))
    st = [tbl + o for o in offs] + [wend]
    return [(st[i], st[i + 1] - st[i], r[st[i]:st[i + 1]]) for i in range(n)]


def dump(slot, want_elem=None, want_master=None):
    off, r = load(slot)
    print("== slot %#x 记录 @%#x len %d" % (slot, off, len(r)))
    for pos, ln, b in ctrls(r):
        if ln < 60:
            continue
        cls = struct.unpack_from("<I", b, 0)[0]
        cid = struct.unpack_from("<I", b, 4)[0]
        el = struct.unpack_from("<I", b, 56)[0]
        if (want_elem is not None and el == want_elem) or (want_master is not None and cid == want_master):
            print("   控件 @%#x len %d cls %#010x cid %#010x elem %#010x" % (pos, ln, cls, cid, el))
            for i in range(0, ln, 4):
                print("      +%02d %s" % (i, b[i:i + 4].hex()))
            return pos, ln, b
    return None


a = dump(0x29, want_elem=0x94C9CEA8)
print()
b = dump(0x2A, want_master=0x99AD7B65)
print()
if a and b:
    ba, bb = a[2], b[2]
    n = min(len(ba), len(bb))
    print("逐 4 字节差异（水平仪原生 vs 0x99AD7B65）:")
    for i in range(0, n, 4):
        wa = struct.unpack_from("<I", ba, i)[0]
        wb = struct.unpack_from("<I", bb, i)[0]
        if wa != wb:
            print("   +%02d  %#010x  !=  %#010x" % (i, wa, wb))
    if len(ba) != len(bb):
        print("   长度不同:", len(ba), len(bb))
