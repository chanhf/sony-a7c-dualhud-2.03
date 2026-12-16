import struct, pathlib, sys

UXC = pathlib.Path(r"D:\fw203\level_histo\a7c-dualhud\fw\viewStlrec.uxc")
data = UXC.read_bytes()

SLOTS = {"0x29": 0x2E10, "0x2a": 0x38F8}


def rec(off):
    tag = struct.unpack_from("<I", data, off - 4)[0]
    tbl_off, w_end, r_len = struct.unpack_from("<III", data, off + 0x18)
    tbl = off + tbl_off
    n = data[tbl]
    offs = list(struct.unpack_from("<%dH" % n, data, tbl + 1))
    return dict(off=off, tag=tag, tbl=tbl, tbl_off=tbl_off, w_end=w_end, r_len=r_len, n=n, offs=offs)


def ctrls(r):
    out = []
    for i, o in enumerate(r["offs"]):
        c = r["tbl"] + o
        wid, fam = struct.unpack_from("<II", data, c + 4)
        out.append((i, o, wid, fam, c))
    return out


def tail(r):
    start = r["tbl"] + 81
    return data[start:start + 6 * r["n"]], start


for name, off in SLOTS.items():
    r = rec(off)
    print("=== slot %s  tag=0x%08X  off=0x%X  tbl=0x%X  w_end=0x%X  r_len=%d  n=%d" %
          (name, r["tag"], r["off"], r["tbl"], r["w_end"], r["r_len"], r["n"]))
    hdr = data[r["tbl"]:r["tbl"] + 81]
    print("  头部 81 B：")
    for i in range(0, 81, 16):
        print("    +%02X  %s" % (i, hdr[i:i + 16].hex(" ")))
    tb, tstart = tail(r)
    print("  尾部起点 0x%X，共 %d 条 × 6 B" % (tstart, r["n"]))
    for i in range(r["n"]):
        e = tb[i * 6:i * 6 + 6]
        a, b, c = struct.unpack("<HHH", e)
        print("    [%02d] %s   %04X %04X %04X" % (i, e.hex(" "), a, b, c))
    print()
