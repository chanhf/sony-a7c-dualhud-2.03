import sys, os
sys.path.insert(0, r"D:\fw203\ref\_fwtool\fwtool.py-72fbdd15ddcc2d2a24ccb52cf8e84b8de98c738a")
from fwtool.archive import ext2

BASE = r"D:\fw203\a7c-fw\unpacked\firmware.tar_unpacked\0700_part_image\dev\nflasha15"
OUT = r"D:\fw203\level_histo\a7c-dualhud\fw"
WANTED = {
    "lib/libObj.so": "libObj.so",
    "lib/viewUnified2.so": "viewUnified2.so",
    "share/app/viewStlrec.uxc": "viewStlrec.uxc",
    "bin/im.elf": "im.elf",
    "lib/libIMDB.so": "libIMDB.so",
}
os.makedirs(OUT, exist_ok=True)
done = {}
with open(BASE, "rb") as f:
    for e in ext2.readExt2(f):
        p = e.path.lstrip("/")
        if p in WANTED:
            dst = os.path.join(OUT, WANTED[p])
            with open(dst, "wb") as o:
                o.write(e.contents.read())
            done[p] = os.path.getsize(dst)
for k, v in done.items():
    print(f"{v:>10}  {k}")
print("files:", len(done), "of", len(WANTED))
