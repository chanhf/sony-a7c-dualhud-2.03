"""在相机侧扫描 /proc/<pid>/mem 的可写匿名区，找 4 字节值 0x70B9EA19（直方图元素 id）。

用法: python tools\\scan_mem.py [hexvalue]
输出：命中地址列表（多份拷贝也列出）
"""
import re
import sys

sys.path.insert(0, r"D:\fw203\touch_probe")
import cam  # noqa: E402

val = int(sys.argv[1], 0) if len(sys.argv) > 1 else 0x70B9EA19
pat = val.to_bytes(4, "little").hex()
pid = cam.pid("im.elf")
print("pid", pid, "pat", pat)

r = cam.send("busybox cat /proc/%d/maps" % pid, "maps", timeout=60)
maps = r.get("output", "") or ""
regs = []
for line in maps.splitlines():
    p = line.split()
    if len(p) < 5:
        continue
    if "x" in p[1] or "w" not in p[1]:
        continue
    if len(p) >= 6 and not p[5].startswith("["):
        continue
    a, b = p[0].split("-")
    lo, hi = int(a, 16), int(b, 16)
    if hi - lo < 0x10000:
        continue
    regs.append((lo, hi))
print("regions", len(regs), "MB", sum(h - l for l, h in regs) / 1048576)

# 分块，每块 ~6MB（约 30-40s 相机时间）
groups, cur, tot = [], [], 0
for lo, hi in regs:
    cur.append((lo, hi))
    tot += hi - lo
    if tot >= 6 * 1048576:
        groups.append(cur)
        cur, tot = [], 0
if cur:
    groups.append(cur)

hits = []
for gi, g in enumerate(groups):
    pairs = " ".join("%x:%x" % (l, h) for l, h in g)
    script = ("for p in %s; do a=${p%%:*}; b=${p#*:}; "
              "s=$((0x$a/4096)); c=$(( (0x$b-0x$a+4095)/4096 )); "
              "echo \"== $a\"; "
              "dd if=/proc/%d/mem bs=4096 skip=$s count=$c 2>/dev/null | "
              "busybox xxd -p -c 4 | grep -n %s; done" % (pairs, pid, pat))
    rr = cam.send("busybox sh -c '" + script + "'", "scan%d" % gi, timeout=300)
    out = rr.get("output", "") or ""
    cur_a = None
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("=="):
            cur_a = int(line[2:].strip(), 16)
        elif ":" in line:
            n = line.split(":", 1)[0]
            if n.isdigit() and cur_a is not None:
                addr = cur_a + (int(n) - 1) * 4
                hits.append(addr)
                print("HIT", hex(addr), flush=True)
    if rr.get("error") or rr.get("stderr"):
        print("ERR group", gi, (rr.get("error") or rr.get("stderr"))[:200])

print("total hits", len(hits))
for a in hits:
    print(hex(a))