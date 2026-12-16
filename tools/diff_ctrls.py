import struct, pathlib

UXC = pathlib.Path(r"D:\fw203\level_histo\a7c-dualhud\fw\viewStlrec.uxc")
data = UXC.read_bytes()

def rec(off):
    tbl_off, w_end, r_len = struct.unpack_from("<III", data, off + 0x18)
    tbl = off + tbl_off
    n = data[tbl]
    offs = list(struct.unpack_from("<%dH" % n, data, tbl + 1))
    return dict(off=off, tbl=tbl, w_end=w_end, r_len=r_len, n=n, offs=offs)

r29 = rec(0x2E10)
r2a = rec(0x38F8)

def ctrls(r):
    out = []
    for i, o in enumerate(r["offs"]):
        c = r["tbl"] + o
        wid, fam = struct.unpack_from("<II", data, c + 4)
        # 下一个控件起点决定长度（同表内按偏移排序）
        nxt = len(data)
        for o2 in r["offs"]:
            if r["tbl"] + o2 > c:
                nxt = min(nxt, r["tbl"] + o2)
        out.append(dict(i=i, off=o, c=c, wid=wid, fam=fam, size=nxt - c))
    return out

c29 = ctrls(r29)
c2a = ctrls(r2a)
ids29 = {x["wid"] for x in c29}
print("0x29 控件 %d 个，0x2a 控件 %d 个" % (len(c29), len(c2a)))
print("\n0x2a 里 0x29 没有的控件：")
for x in c2a:
    if x["wid"] not in ids29:
        print("  [%02d] id=0x%08X fam=0x%08X size=%d off=0x%X" % (x["i"], x["wid"], x["fam"], x["size"], x["off"]))
        print("       body: %s" % data[x["c"]:x["c"] + x["size"]].hex(" "))
print("\n0x29 里 0x2a 没有的控件：", [hex(x["wid"]) for x in c29 if x["wid"] not in {y["wid"] for y in c2a}])
print("\n两边都有的控件，但 fam 不同的：")
m29 = {x["wid"]: x for x in c29}
for x in c2a:
    y = m29.get(x["wid"])
    if y and (y["fam"] != x["fam"] or y["size"] != x["size"]):
        print("  id=0x%08X  fam29=0x%08X fam2a=0x%08X  size29=%d size2a=%d" % (x["wid"], y["fam"], x["fam"], y["size"], x["size"]))
print("\n两记录 w_end/r_len: 0x29 %#x/%d   0x2a %#x/%d" % (r29["w_end"], r29["r_len"], r2a["w_end"], r2a["r_len"]))
