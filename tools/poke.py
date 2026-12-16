"""联机：按模块内相对地址读写内存里的一小段（默认只读，--write 才写）。

用法：
  python tools\\poke.py vu2 0x1B5FD6 2
  python tools\\poke.py vu2 0x1B5FD6 2 --write 2101

写前会打印原字节，写后回读并比对，方便随时还原。
"""
import argparse
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "ram"))
import ram_dualhud as R  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("module")
    ap.add_argument("off", type=lambda s: int(s, 0))
    ap.add_argument("n", type=int)
    ap.add_argument("--write", default=None, help="要写入的十六进制字节串，如 2101")
    a = ap.parse_args()

    ALIAS = {"vu2": "viewUnified2.so", "libobj": "libObj.so", "caution": "CautionConfig.so"}
    name = ALIAS.get(a.module.lower(), a.module if a.module.endswith(".so") else a.module + ".so")
    pid = R.pid()
    base = R.module_base(pid, name)
    if not base:
        raise SystemExit("拿不到 %s 基址" % a.module)
    addr = base + a.off
    old = R.read_mem(pid, addr, a.n)
    print("%s 基址 0x%08X  +0x%X -> 0x%08X  原字节 %s"
          % (a.module, base, a.off, addr, old.hex()))
    if a.write:
        new = bytes.fromhex(a.write)
        if len(new) != a.n:
            raise SystemExit("长度不符：要写 %d B，给了 %d B" % (a.n, len(new)))
        R.write_mem(pid, addr, new)
        back = R.read_mem(pid, addr, a.n)
        print("  写入 %s  回读 %s  %s" % (new.hex(), back.hex(),
                                        "一致" if back == new else "不一致！"))


if __name__ == "__main__":
    main()