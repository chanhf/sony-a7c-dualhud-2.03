"""只读：在 0x2D200000-0x2D300000 找控件实例（word0 = vtable）。
带对照：GEN_Histogram 的 vtable 已知 = lib+0x13B3060（由实例 0x2D2AC1B8 word0 反推），
必须先被扫到，否则说明扫描本身不可信。"""
import sys, struct
sys.path.insert(0, r"D:\fw203\level_histo\a7c-dualhud\ram")
import ram_dualhud as R
pid=R.pid(); lib=R.module_base(pid,"libObj.so")
print("libObj=0x%08X" % lib, flush=True)
cands={"Histogram(vt=lib+13B3060)":lib+0x13B3060,
       "LvlBar?(vt=lib+1386408)":lib+0x1386408,
       "LvlBar?(vt=lib+1386410)":lib+0x1386410,
       "LvlBar?(vt=lib+1386424)":lib+0x1386424,
       "LvlBar?(vt=lib+1386428)":lib+0x1386428}
pats={k:struct.pack("<I",v) for k,v in cands.items()}
lo,hi=0x2D200000,0x2D300000
chunk=8192; addr=lo; hits={k:[] for k in pats}
while addr<hi:
    n=min(chunk,hi-addr)
    try: buf=R.read_mem(pid,addr,n)
    except Exception as e:
        print("读失败 0x%08X %s"%(addr,e), flush=True); break
    if len(buf)<n:
        print("短读 0x%08X %d/%d"%(addr,len(buf),n), flush=True); break
    for k,p in pats.items():
        i=buf.find(p)
        while i>=0:
            if i%4==0: hits[k].append(addr+i)
            i=buf.find(p,i+4)
    addr+=n
    if addr % (128*1024) == 0: print("  ...0x%08X" % addr, flush=True)
print("扫描完成")
for k,v in hits.items():
    print("[%s] %d 处: %s" % (k, len(v), [hex(x) for x in v[:8]]), flush=True)
