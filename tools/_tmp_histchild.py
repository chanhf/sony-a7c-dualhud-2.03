import struct, pathlib
u=pathlib.Path(r"D:\fw203\level_histo\a7c-dualhud\fw\viewStlrec.uxc").read_bytes()
cnt=u[0x0C]; base=0x10+cnt*2+6
def rec(slot):
    val=struct.unpack_from("<H",u,0x10+slot*2)[0]; off=base+val*4
    return u[off:off+struct.unpack_from("<I",u,off+0x20)[0]]
h=rec(0x2A); l=rec(0x29)
ids_h=[0x70B9EA19,0xE732DE25,0x63B15662,0xED8B542C,0x8A6A3EEB,0xD3911EB8,0x064A2EF8]
print("hist 页各 child 是否也存在于 level 记录：")
for i in ids_h:
    print("  0x%08X  in 0x2a=%s  in 0x29=%s" % (i, h.find(struct.pack("<I",i))>=0, l.find(struct.pack("<I",i))>=0))
print()
print("0x2a 独有控件 body（45/53 B）:")
for slot,name in ((0x2A,"0x2a"),):
    r=rec(slot); tbl,we,rl=struct.unpack_from("<III",r,0x18); n=r[tbl]
    offs=list(struct.unpack_from("<%dH"%n,r,tbl+1)); st=[tbl+o for o in offs]+[we]
    for i in range(n):
        w=r[st[i]:st[i+1]]; wid=struct.unpack_from("<I",w,4)[0]
        if wid in (0x51796E00,0x6F81F01A):
            print("  id=0x%08X len=%d  %s"%(wid,len(w),w.hex(" ")))
