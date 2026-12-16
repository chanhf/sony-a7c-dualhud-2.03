"""4 字节字面量补丁（只改一个 .text 字面量，带原值校验与还原）。

用法：
  python patch_lit.py check  <mod> <off> <expect_hex>
  python patch_lit.py write  <mod> <off> <expect_hex> <new_hex>
  python patch_lit.py restore <mod> <off> <orig_hex>

mod: vu2 | libObj
off: 模块内虚地址（运行时 = 基址 + off）
"""
import argparse
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ram_dualhud as R
import ground as G

MODS = {"vu2": "viewUnified2.so", "libObj": "libObj.so"}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["check", "write", "restore"])
    ap.add_argument("mod", choices=list(MODS))
    ap.add_argument("off", type=lambda s: int(s, 0))
    ap.add_argument("val")
    ap.add_argument("new", nargs="?")
    a = ap.parse_args()

    p = R.pid()
    base = G.base_of(p, MODS[a.mod])
    if not base:
        raise SystemExit("基址读取失败")
    addr = base + a.off
    want = struct.pack("<I", int(a.val, 16))
    cur = R.read_mem(p, addr, 4)
    if len(cur) != 4:
        raise SystemExit("读取失败")
    print("%s+%#x = %#x  addr=%#x  现值=%s" % (a.mod, a.off, addr, addr, cur.hex()))

    if a.cmd == "check":
        print("与期望 %s %s" % (want.hex(), "一致" if cur == want else "不一致"))
        return

    if a.cmd == "write":
        if not a.new:
            raise SystemExit("write 需要 new")
        if cur != want:
            raise SystemExit("原值不符（期望 %s，实际 %s），拒绝写入" % (want.hex(), cur.hex()))
        nb = struct.pack("<I", int(a.new, 16))
        R.write_verify(p, addr, nb)
        print("已写入 %s；回读 %s" % (nb.hex(), R.read_mem(p, addr, 4).hex()))
        return

    R.write_verify(p, addr, want)
    print("已还原 %s；回读 %s" % (want.hex(), R.read_mem(p, addr, 4).hex()))


if __name__ == "__main__":
    main()
