"""只读扫描：在 libObj 的 .data / .bss 里找 LkmDispmode 实例。

特征：对象首字 vptr == libObj 基址 + 0x13892D8
布局：+0x0c 当前模式 / +0x10 旧模式 / +0x14 最近请求值

全程只读，不写任何字节。按 B37 教训限速，避免打死 Senser 通道。
用法：python find_dispmode.py [--blk 4096] [--seg bss|data|both] [--pause 0.15]
"""
import argparse
import struct
import sys
import time

sys.path.insert(0, r"D:\fw203\level_histo\a7c-dualhud\ram")
import ram_dualhud as R
import ground as G

VPTR_OFF = 0x13892D8
SEGS = {                      # (vaddr, size) 来自 libObj 节表
    "data": (0x13DCD70, 0x77710),
    "bss": (0x1454480, 0x3FAA4),
}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--blk", type=int, default=4096)
    ap.add_argument("--seg", default="both")
    ap.add_argument("--pause", type=float, default=0.15)
    a = ap.parse_args()

    p = R.pid()
    base = G.base_of(p, "libObj.so")
    if not base:
        raise SystemExit("拿不到 libObj 基址")
    vptr = base + VPTR_OFF
    pat = struct.pack("<I", vptr)
    print("pid=%d libObj=%#x  目标 vptr=%#x  块长=%d" % (p, base, vptr, a.blk))

    names = ["bss", "data"] if a.seg == "both" else [a.seg]
    calls = 0
    found = []
    for nm in names:
        va, sz = SEGS[nm]
        lo = base + va
        print("--- 扫 %s  %#x .. %#x  (%d KB) ---" % (nm, lo, lo + sz, sz // 1024))
        for off in range(0, sz, a.blk):
            n = min(a.blk, sz - off)
            addr = lo + off
            try:
                d = R.read_mem(p, addr, n)
            except Exception as exc:                      # noqa: BLE001
                print("!! 通道异常，停在 %#x：%s" % (addr, exc))
                print("已发 %d 次读；命中 %d 个" % (calls, len(found)))
                return 2
            calls += 1
            if len(d) != n:
                print("!! %#x 读到 %d/%d 字节，跳过" % (addr, len(d), n))
            k = d.find(pat)
            while k >= 0:
                obj = addr + k
                found.append(obj)
                print("  ** 命中对象 %#x (段内偏移 %#x)" % (obj, va + off + k))
                k = d.find(pat, k + 1)
            if calls % 20 == 0:
                print("   ...已读 %d 次，到 %#x" % (calls, addr))
            time.sleep(a.pause)

    print("扫描完成：共 %d 次读，命中 %d 个" % (calls, len(found)))
    for obj in found:
        d = R.read_mem(p, obj, 24)
        if len(d) >= 24:
            w = struct.unpack("<6I", d[:24])
            print("对象 %#x: vptr=%#x  +4=%#x +8=%#x  模式(+c)=%d 旧(+10)=%d 请求(+14)=%d"
                  % (obj, w[0], w[1], w[2], w[3], w[4], w[5]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
