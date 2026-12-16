"""在 libObj 的 vtable 段（偏移 0x1361148..0x1493F24）里只读搜索指向 getLevel/setLevel 的槽，
用来反查 GEN_IconLevelBar 的 vtable 地址。"""
import sys, struct
sys.path.insert(0, r"D:\fw203\level_histo\a7c-dualhud\ram")
import ram_dualhud as R
pid=R.pid(); lib=R.module_base(pid,"libObj.so")
print("libObj=0x%08X" % lib)
names={0x144255:"getLevel",0x144365:"setLevel",0x1446B1:"openLevelBar",
       0x144619:"moveHlt",0x144841:"setDispNum",0x1441B5:"setOnImage",
       0x1441BF:"setOffImage",0x144231:"setDirectionType",0x144285:"C1",
       0x14473D:"D1",0x1441F1:"setSize"}
pats={n:struct.pack("<I",lib+o) for o,n in names.items()}
lo=lib+0x1361148; hi=lib+0x1493F24
chunk=6144; addr=lo; hits=[]
while addr<hi:
    n=min(chunk,hi-addr)
    try: buf=R.read_mem(pid,addr,n)
    except Exception as e:
        print("读失败 0x%08X %s"%(addr,e)); break
    if len(buf)<n:
        print("短读 0x%08X %d/%d"%(addr,len(buf),n)); break
    for nm,p in pats.items():
        i=buf.find(p)
        while i>=0:
            if i%4==0: hits.append((addr+i,nm))
            i=buf.find(p,i+4)
    addr+=n
print("扫描完成，命中 %d 处" % len(hits))
for a,nm in hits:
    print("  0x%08X  (lib+0x%X) 槽指向 %s" % (a, a-lib, nm))
# 归组：同一 vtable 相差 4 的连续槽
