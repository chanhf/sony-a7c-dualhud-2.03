"""按真实 maps 段扫：找 GEN_Histogram / GEN_IconLevelBar 实例。"""
import sys, struct
sys.path.insert(0, r"D:\fw203\level_histo\a7c-dualhud\ram")
import ram_dualhud as R
pid=R.pid(); lib=R.module_base(pid,"libObj.so")
print("pid=%d libObj=0x%08X" % (pid,lib))
T={"histo":lib+0x13B3060, "lvl":lib+0x1386420}
print("targets:", {k:hex(v) for k,v in T.items()})
m=R.maps(pid)
segs=[x for x in m if x["perm"].startswith("rw") and x["lo"]>=0x2C000000 and x["hi"]<=0x2F000000]
print("候选段:", [(hex(x["lo"]),hex(x["hi"])) for x in segs])
pats={k:struct.pack("<I",v) for k,v in T.items()}
for x in segs:
    lo,hi=x["lo"],x["hi"]
    hits={k:[] for k in pats}
    a=lo
    while a<hi:
        n=min(6144,hi-a)
        try: buf=R.read_mem(pid,a,n)
        except Exception as e:
            print("  段 0x%08X 读失败 %s" % (a,e)); break
        if len(buf)<n:
            print("  段内短读 0x%08X (%d/%d)" % (a,len(buf),n)); break
        for k,p in pats.items():
            i=buf.find(p)
            while i>=0:
                if i%4==0: hits[k].append(a+i)
                i=buf.find(p,i+4)
        a+=n
    if any(hits.values()):
        print("段 0x%08X-0x%08X: %s" % (lo,hi,{k:[hex(v) for v in vv[:6]]+(["…%d"%len(vv)] if len(vv)>6 else []) for k,vv in hits.items() if vv}))
