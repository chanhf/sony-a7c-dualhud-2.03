import sys
sys.path.insert(0, r"C:\Users\ccchf\WorkBuddy\2026-12-14-00-37-53\a7c-adapter")
from elftools.elf.elffile import ELFFile
for tag,P in (("vu2",r"D:\fw203\level_histo\a7c-dualhud\fw\viewUnified2.so"),
              ("libObj",r"D:\fw203\level_histo\a7c-dualhud\fw\libObj.so")):
    e=ELFFile(open(P,"rb")); seen=set(); out=[]
    for sec in (".dynsym",".symtab"):
        s=e.get_section_by_name(sec)
        if not s: continue
        for sy in s.iter_symbols():
            n=sy.name
            if n and sy["st_value"] and n not in seen:
                seen.add(n); out.append((sy["st_value"]&~1,n,sy["st_size"]))
    print("="*12, tag)
    kws=("WaterLevel","Compass","Tilt","Digital","Gravity","Grav","Accel","LevelBar","LevelMatch","Level")
    for a,n,sz in sorted(out):
        if any(k in n for k in kws) and "ExternalFlash" not in n and "Audio" not in n and "MyDial" not in n and "Setting" not in n:
            print("  0x%06X %5d %s" % (a,sz,n[:110]))
