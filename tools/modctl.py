# -*- coding: utf-8 -*-
"""modctl.py —— DualHud.mod 的联机检查/开关工具（只读写 libObj 便签与两个钩子点）。

便签布局（libObj + 0x1468C00，64 B）：
  +0x00 magic 'DHUD'      +0x04 钩子调用计数     +0x08 换指针命中数
  +0x0C 载荷长度           +0x10 flags（功能开关） +0x18 最近一次 mode

flags：
  bit0  = 换记录指针（用自带载荷 0xD1153927 母版）
  bit2-3= 00 原样 / 01(4) 强制 setHistogram 参数 0 / 10(8) 强制 1

用法：
  python modctl.py status
  python modctl.py flags 4
  python modctl.py arm / disarm
  python modctl.py hooks        # 只看两个钩子点是否已被 core 打上跳板
"""
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "ram"))
import ram_dualhud as R  # noqa: E402

SCRATCH_OFF = 0x1468C00
LIBOBJ = "libObj.so"
VU2 = "viewUnified2.so"
H0_OFF, H1_OFF = 0x5E979A, 0x1B5FC8
H0_HEAD = bytes.fromhex("dff804f000bf")                       # 跳板前 6 B
H1_HEAD = bytes.fromhex("dff804f000bf00bf")                   # H1 多一个 nop 占位
MAGIC = 0x44554844                                            # 旧字段，仅留作兼容


def ctx():
    pid = R.pid()
    if not pid:
        raise SystemExit("拿不到 pid（相机没连上？）")
    lo = R.module_base(pid, LIBOBJ)
    if not lo:
        raise SystemExit("拿不到 libObj 基址")
    vu2 = R.module_base(pid, VU2)
    return pid, lo, vu2


def rd(pid, addr, n):
    d = R.read_mem(pid, addr, n)
    if len(d) != n:
        raise SystemExit(f"读 0x{addr:X} 失败（长度 {len(d)}）")
    return d


def cmd_status(a):
    pid, lo, vu2 = ctx()
    a_ = lo + SCRATCH_OFF
    d = rd(pid, a_, 32)
    arm, hits, swap_hits, plen, flags, mode = struct.unpack_from("<IIIIII", d, 0)
    print(f"libObj=0x{lo:X}  vu2=0x{vu2:X}  pid={pid}")
    print(f"便签 0x{a_:X}: arm={arm}  {'（换指针已使能）' if arm == 1 else '（未使能，钩子只计数）'}")
    print(f"  钩子调用次数 : {hits}")
    print(f"  换指针命中   : {swap_hits}")
    print(f"  载荷长度     : {plen}")
    print(f"  flags        : 0x{flags:X}  -> 门控={ {0: '原样', 4: '强制0', 8: '强制1'}.get(flags & 0xC, '未知') }")
    print(f"  最近 mode    : {mode}")
    if plen:
        tag = struct.unpack("<I", rd(pid, lo + 0x1468000, 4))[0]
        print(f"  载荷首字     : 0x{tag:08X} {'（= 页3 记录 tag，正确）' if tag == 0x7E008029 else ''}")


def cmd_flags(a):
    pid, lo, _ = ctx()
    old = struct.unpack("<I", rd(pid, lo + SCRATCH_OFF + 0x10, 4))[0]
    R.write_mem(pid, lo + SCRATCH_OFF + 0x10, struct.pack("<I", a.value & 0xFFFFFFFF))
    new = struct.unpack("<I", rd(pid, lo + SCRATCH_OFF + 0x10, 4))[0]
    print(f"flags 0x{old:X} -> 0x{new:X}  回读{'一致' if new == (a.value & 0xFFFFFFFF) else '不一致！'}")


def cmd_hooks(a):
    pid, lo, vu2 = ctx()
    # fixup 各钩子独立：H0=6（取字位置 target+6），H1=8（取字位置 target+8）
    for name, base, off, head, fix in (("H0 libObj+0x5E979A", lo, H0_OFF, H0_HEAD, 6),
                                       ("H1 vu2+0x1B5FC8", vu2, H1_OFF, H1_HEAD, 8)):
        d = rd(pid, base + off, 12)
        patched = d[:fix] == head[:fix]
        entry = struct.unpack_from("<I", d, fix)[0] if patched else 0
        print(f"{name}: {d.hex()}  {'已挂跳板 entry=0x%08X' % entry if patched else '原厂字节（未挂）'}")


def main():
    import argparse
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status")
    p = sub.add_parser("flags")
    p.add_argument("value", type=lambda s: int(s, 0))
    sub.add_parser("hooks")
    sub.add_parser("arm")
    sub.add_parser("disarm")
    a = ap.parse_args()
    if a.cmd == "status":
        cmd_status(a)
    elif a.cmd == "hooks":
        cmd_hooks(a)
    elif a.cmd == "flags":
        cmd_flags(a)
    elif a.cmd in ("arm", "disarm"):
        pid, lo, _ = ctx()
        # 开关在便签 +0x00（钩子比较 *(u32*)(scratch+0) == 1），不是 flags 的 bit0
        cur = struct.unpack("<I", rd(pid, lo + SCRATCH_OFF, 4))[0]
        new = 1 if a.cmd == "arm" else 0
        R.write_mem(pid, lo + SCRATCH_OFF, struct.pack("<I", new))
        back = struct.unpack("<I", rd(pid, lo + SCRATCH_OFF, 4))[0]
        print(f"arm {cur} -> {back}（{'已使能换指针' if back == 1 else '已关'}，回读{'一致' if back == new else '不一致！'}）")


if __name__ == "__main__":
    main()