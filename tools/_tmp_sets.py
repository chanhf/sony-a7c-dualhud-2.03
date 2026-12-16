import struct, pathlib
u = pathlib.Path(r"D:\fw203\level_histo\a7c-dualhud\fw\viewStlrec.uxc").read_bytes()
cnt = u[0x0C]; base = 0x10 + cnt*2 + 6
def so(s): return base + struct.unpack_from("<H", u, 0x10+s*2)[0]*4
def ids(off):
    tbl = off + struct.unpack_from("<I", u, off+0x18)[0]
    n = u[tbl]; out=[]
    for o in struct.unpack_from("<%dH"%n, u, tbl+1):
        out.append(struct.unpack_from("<I", u, tbl+o+4)[0])
    return out
s = {k:set(ids(so(k))) for k in (0x26,0x27,0x28,0x29,0x2a,0x32,0x35,0x37,0x38,0x39)}
for a,b in ((0x37,0x35),(0x35,0x37),(0x29,0x28),(0x28,0x29),(0x2a,0x32),(0x32,0x2a)):
    print("0x%02x - 0x%02x :"% (a,b), [hex(x) for x in sorted(s[a]-s[b])])
