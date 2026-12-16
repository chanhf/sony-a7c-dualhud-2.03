"""轮询 GetMode 诊断桩的环形便签，累积所有不同的 (调用点, 模式) 组合。

环形只有 8 格，单次读会漏掉 earlier 调用；轮询累积可以覆盖整个切页过程。
只读，不写。用法：python poll_mode.py [--secs 90] [--every 2]
"""
import argparse
import struct
import sys
import time

sys.path.insert(0, r"D:\fw203\level_histo\a7c-dualhud\ram")
import ram_dualhud as R
import ground as G

SCRATCH2 = 0x1468000 + 0x100


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--secs", type=int, default=90)
    ap.add_argument("--every", type=float, default=2.0)
    a = ap.parse_args()

    p = R.pid()
    base = G.base_of(p, "libObj.so")
    vu = G.base_of(p, "viewUnified2.so")
    scr = base + SCRATCH2
    print("pid=%d libObj=%#x vu2=%s" % (p, base, hex(vu) if vu else "?"))

    seen = {}
    last_cnt = -1
    t0 = time.time()
    while time.time() - t0 < a.secs:
        try:
            d = R.read_mem(p, scr, 0x50)
        except Exception as exc:                          # noqa: BLE001
            print("通道异常，停止：%s" % exc)
            break
        if len(d) < 0x50:
            time.sleep(a.every)
            continue
        cnt = struct.unpack_from("<I", d, 0)[0]
        for i in range(8):
            lr, mode = struct.unpack_from("<II", d, 8 + i * 8)
            if not lr:
                continue
            if base <= lr < base + 0x1500000:
                where = "libObj+%#x" % (lr - base)
            elif vu and vu <= lr < vu + 0xC00000:
                where = "vu2+%#x" % (lr - vu)
            else:
                where = "%#x" % lr
            key = (where, mode)
            if key not in seen:
                seen[key] = cnt
                print("[%5.1fs] 新组合 %-22s mode=%d  (计数 %d)"
                      % (time.time() - t0, where, mode, cnt))
        if cnt != last_cnt:
            last_cnt = cnt
        time.sleep(a.every)

    print("---- 汇总：共 %d 种组合，末次计数 %d ----" % (len(seen), last_cnt))
    for (where, mode), c in sorted(seen.items()):
        print("  %-22s mode=%d" % (where, mode))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
