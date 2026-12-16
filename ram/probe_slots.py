"""校验洞穴/便签/缓冲三处在本次开机是否可读写（只读探测 + 原样写回演练）。

参数：--libobj-base（十六进制/十进制）
"""
import argparse
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ram_dualhud as R  # noqa: E402

CAVE_OFF = 0x011919D2
SCRATCH_OFF = 0x1468000
BUF_OFF = 0x1469000


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--libobj-base", type=lambda x: int(x, 0), required=True)
    ap.add_argument("--drill", action="store_true", help="对便签/缓冲做原样写回演练")
    a = ap.parse_args()

    p = R.pid()
    lo = a.libobj_base
    cave, scr, buf = lo + CAVE_OFF, lo + SCRATCH_OFF, lo + BUF_OFF
    print("pid=%d libObj=%#x" % (p, lo))
    for name, addr, n in (("洞穴", cave, 64), ("便签", scr, 64), ("缓冲", buf, 64)):
        b = R.read_mem(p, addr, n)
        if len(b) != n:
            print("%s %#x  读失败（%d B）-> 不可用" % (name, addr, len(b)))
            continue
        zero = b == b"\x00" * n
        print("%s %#x  可读  %s  %s" % (name, addr, "全零" if zero else b[:16].hex(" "),
                                        ""))
    if a.drill:
        for name, addr in (("便签", scr), ("缓冲", buf)):
            b1 = R.read_mem(p, addr, 64)
            if len(b1) != 64:
                print("%s 读失败，跳过演练" % name)
                continue
            R.write_mem(p, addr, b1)
            b2 = R.read_mem(p, addr, 64)
            print("%s 原样写回演练: %s" % (name, "一致" if b2 == b1 else "**不一致**"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
