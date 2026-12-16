import struct, pathlib
u=pathlib.Path(r"D:\fw203\level_histo\a7c-dualhud\fw\viewStlrec.uxc").read_bytes()
cnt=u[0x0C]; base=0x10+cnt*2+6
def rec(slot):
    val=struct.unpack_from("<H",u,0x10+slot*2)[0]; off=base+val*4
    return u[off:off+struct.unpack_from("<I",u,off+0x20)[0]]
def ws(slot):
    r=rec(slot); tbl,we,rl=struct.unpack_from("<III",r,0x18); n=r[tbl]
    offs=list(struct.unpack_from("<%dH"%n,r,tbl+1)); st=[tbl+o for o in offs]+[we]
    out={}
    for i in range(n):
        w=r[st[i]:st[i+1]]; wid=struct.unpack_from("<I",w,4)[0]
        child=struct.unpack_from("<I",w,len(w)-4)[0] if len(w)>=8 else 0
        out[wid]=(len(w),child)
    return out
for slot in (0x2A,0x29,0x35,0x37):
    m=ws(slot); print("== slot 0x%02X  控件 %d"%(slot,len(m)))
    for k,(ln,ch) in m.items():
        if k in (0x6C68345E,0xD1083927,0xD1133927,0xD1053927,0xD1073927,0xD1143927,0x99AD7B65,0x9133149F):
            print("   id=0x%08X len=%2d child=0x%08X"%(k,ln,ch))
