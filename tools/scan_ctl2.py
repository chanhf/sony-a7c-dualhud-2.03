"""按正确 vtable 基址扫实例：histo=lib+13B3060（对照）, lvl=lib+1386420。"""
import sys, struct
sys.path.insert(0, r"D:\fw203\level_histo\a7c-dualhud\ram")
import ram_dualhud as R
pid=R.pid(); lib=R.module_base(pid,"libObj.so")
T={"histo":lib+0x13B3060, "lvl":lib+0x1386420}
print("libObj=0x%08X  targets=%s" % (lib, {k:hex(v) for k,v in T.items()}), flush=True)
pats={k:struct.pack("<I",v) for k,v in T.items()}
lo,hi=0x2D200000,0x2D300000; chunk=8192
hits={k:[] for k in pats}; addr=lo
while addr<hi:
    n=min(chunk,hi-addr)
    try: buf=R.read_mem(pid,addr,n)
    except Exception as e:
        print("读失败 0x%08X %s"%(addr,e),flush=True); break
    if len(buf)<n: print("短读 0x%08X"%addr,flush=True); break
    for k,p in pats.items():
        i=buf.find(p)
        while i>=0:
            if i%4==0: hits[k].append(addr+i)
            i=buf.find(p,i+4)
    addr+=n
for k,v in hits.items():
    print("[%s] %d 处" % (k,len(v)), flush=True)
    for a in v[:10]:
        try:
            b=R.read_mem(pid,a,0x1A0)
            w=struct.unpack_from("<I",b,0)[0]; w1=struct.unpack_from("<I",b,4)[0]
            ang=struct.unpack_from("<h",b,0x17e)[0]
            u8a=b[0x180] if len(b)>0x180 else -1
            u8b=b[0x17c] if len(b)>0x17c else -1
            print("   0x%08X vt=%08X w1=%08X ang(+17E)=%d +180=%d +17C=%d"%(a,w,w1,ang,u8a,u8b),flush=True)
        except Exception as e:
            print("   0x%08X dump失败 %s"%(a,e),flush=True)
