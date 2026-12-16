"""只读：在指定内存段里找 vtable 命中（控件实例），并 dump 前后字段。
用法: python tools\\scan_vt.py --lo 0x2D200000 --hi 0x2D300000 [--vt 0x1234,0x5678]
不给 --vt 就用内置（vu2 基址 + 已知相对 vtable）。
"""
import argparse, struct, sys, os
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "ram"))
import ram_dualhud as R

REL = {"GEN_Histogram": 0xB3A5E0, "GEN_IconLevelBar": 0xB28788,
       "GEN_IconLevelMatch": 0xB25D08, "WidgetBase": 0xB35EE8}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lo", required=True); ap.add_argument("--hi", required=True)
    ap.add_argument("--vt", default=None); ap.add_argument("--chunk", type=int, default=4096)
    ap.add_argument("--dump", type=lambda s: int(s, 0), default=0x60)
    a = ap.parse_args()
    lo, hi = int(a.lo, 0), int(a.hi, 0)
    pid = R.pid()
    if a.vt:
        targets = {("0x%08X" % int(v, 0)): int(v, 0) for v in a.vt.split(",")}
    else:
        vb = R.module_base(pid, "viewUnified2.so")
        print("vu2=0x%08X" % vb)
        targets = {n: vb + r for n, r in REL.items() if r < 0x800000}
    pats = {n: struct.pack("<I", v & 0xFFFFFFFF) for n, v in targets.items()}
    for n, v in targets.items():
        print("  目标 %-18s 0x%08X" % (n, v))
    hits = {n: [] for n in pats}
    addr = lo
    while addr < hi:
        n = min(a.chunk, hi - addr)
        try:
            buf = R.read_mem(pid, addr, n)
        except Exception as e:
            print("  读 0x%08X 失败: %s" % (addr, e)); return 1
        if len(buf) < n:
            print("  短读 0x%08X (%d/%d)，停" % (addr, len(buf), n)); break
        for name, pat in pats.items():
            off = buf.find(pat)
            while off >= 0:
                if off % 4 == 0:
                    hits[name].append(addr + off)
                off = buf.find(pat, off + 4)
        addr += n
    print("\n扫描完成 %d KB" % ((hi - lo) // 1024))
    for name, addrs in hits.items():
        print("\n[%s] 命中 %d 处" % (name, len(addrs)))
        for h in addrs[:12]:
            try:
                buf = R.read_mem(pid, h, a.dump)
            except Exception as e:
                print("  0x%08X dump 失败 %s" % (h, e)); continue
            words = " ".join("%08X" % w for w in struct.unpack_from("<%dI" % (len(buf)//4), buf))
            print("  0x%08X  %s" % (h, words))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
