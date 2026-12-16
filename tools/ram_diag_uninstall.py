"""把某个已 RAM 安装的 DIAGx.mod 的钩点还原为原厂字节，并把洞穴里对应的代码区清零。

用法:
  python tools\\ram_diag_uninstall.py --mod build\\DIAG12.mod
"""
from __future__ import annotations

import argparse
import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "ram"))
import ram_dualhud as R  # noqa: E402

CAVE_OFF = 0x01191E00
JMP4 = bytes.fromhex("dff800f0")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mod", required=True)
    a = ap.parse_args()
    blob = open(a.mod, "rb").read()
    magic, ver, flags, raw_name, code_size, fnv, bss, on, off, nhooks = \
        struct.unpack_from("<III32s6I", blob, 0)
    assert magic == 0x444F4D53 and ver == 2
    pid = R.pid()
    lib = R.module_base(pid, "libObj.so")
    vu2 = R.module_base(pid, "viewUnified2.so")
    print("pid=%d libObj=%#010x viewUnified2=%#010x code_size=%d hooks=%d"
          % (pid, lib, vu2, code_size, nhooks))
    for i in range(nhooks):
        pos = 68 + i * 40
        target, patch, fixup, pad, orig, tmpl = struct.unpack_from("<IBB2s16s16s", blob, pos)
        if 0x155E6000 <= target < 0x16385000:
            addr = vu2 + (target - 0x155E6000)
        elif 0x05D00000 <= target < 0x07190000:
            addr = lib + (target - 0x05D00000)
        else:
            raise SystemExit("钩点 %#x 不在已知库范围" % target)
        cur = R.read_mem(pid, addr, patch)
        if cur.startswith(JMP4) and cur != orig[:patch]:
            R.write_mem(pid, addr, orig[:patch])
            rb = R.read_mem(pid, addr, patch)
            print("  [还原] %#010x -> %s %s" % (addr, rb.hex(), "OK" if rb == orig[:patch] else "失败!!"))
        elif cur == orig[:patch]:
            print("  [已是原厂] %#010x" % addr)
        else:
            print("  [!! 未知字节] %#010x %s（未动）" % (addr, cur.hex()))
    cave = lib + CAVE_OFF
    cur = R.read_mem(pid, cave, 16)
    print("洞穴前 16B: %s" % cur.hex())
    if any(R.read_mem(pid, cave, code_size)):
        R.write_mem(pid, cave, b"\0" * code_size)
        back = R.read_mem(pid, cave, code_size)
        print("[清零洞穴] %d B -> %s" % (code_size, "一致" if not any(back) else "不一致!!"))
    print("完成")


if __name__ == "__main__":
    main()