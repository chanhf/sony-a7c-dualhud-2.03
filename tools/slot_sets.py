import struct, pathlib

UXC = pathlib.Path(r"D:\fw203\level_histo\a7c-dualhud\fw\viewStlrec.uxc")
u = UXC.read_bytes()
cnt = u[0x0C]
base = 0x10 + cnt * 2 + 6


def slot_off(slot):
    val = struct.unpack_from("<H", u, 0x10 + slot * 2)[0]
    return base + val * 4


def rec(off):
    tbl = off + struct.unpack_from("<I", u, off + 0x18)[0]
    w_end = struct.unpack_from("<I", u, off + 0x1C)[0]
    r_len = struct.unpack_from("<I", u, off + 0x20)[0]
    n = u[tbl]
    offs = list(struct.unpack_from("<%dH" % n, u, tbl + 1))
    out = []
    for o in offs:
        c = tbl + o
        wid = struct.unpack_from("<I", u, c + 4)[0]
        out.append(wid)
    return dict(off=off, tbl=tbl, w_end=w_end, r_len=r_len, n=n, ids=out)


sets = {}
for k in (0x28, 0x29, 0x2A, 0x32, 0x35, 0x37, 0x38, 0x39):
    r = rec(slot_off(k))
    sets[k] = r
    print("slot 0x%02X off=0x%X tbl=0x%X n=%d r_len=%d w_end=0x%X" % (k, r["off"], r["tbl"], r["n"], r["r_len"], r["w_end"]))

s = {k: set(v["ids"]) for k, v in sets.items()}
print("\n0x2a 独有（相对 0x29）:", [hex(x) for x in sorted(s[0x2A] - s[0x29])])
print("0x29 独有（相对 0x2a）:", [hex(x) for x in sorted(s[0x29] - s[0x2A])])
print("\n0x35 独有（相对 0x2a）:", [hex(x) for x in sorted(s[0x35] - s[0x2A])])
print("0x2a 独有（相对 0x35）:", [hex(x) for x in sorted(s[0x2A] - s[0x35])])
print("\n0x37 独有（相对 0x29）:", [hex(x) for x in sorted(s[0x37] - s[0x29])])
print("0x29 独有（相对 0x37）:", [hex(x) for x in sorted(s[0x29] - s[0x37])])
print("\n0x35∩0x2a 交集大小:", len(s[0x35] & s[0x2A]), " 0x29∩0x37:", len(s[0x29] & s[0x37]))
