import sys
sys.path.insert(0,"tools")
from disasm import Elf, stub
def pltmap(e):
    if ".plt" not in e.secs: return {}
    p=e.secs[".plt"]; out={}
    for a in range(p["addr"], p["addr"]+p["size"], 4):
        try: slot,nm=stub(e,a)
        except Exception: continue
        if slot and nm: out.setdefault(a,nm)
    return out
if __name__=="__main__":
    e=Elf(sys.argv[1]); m=pltmap(e)
    import re
    rx=re.compile(sys.argv[2]) if len(sys.argv)>2 else None
    for a,nm in sorted(m.items()):
        if rx is None or rx.search(nm): print("%#08x  %s"%(a,nm))
