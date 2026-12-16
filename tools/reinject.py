"""联机：一次把本轮所有 RAM 改动重新打上（断电后重跑）。

做三件事，全部幂等：
  1. arm：便签 +0x00 写 1，允许 H0 换记录指针；
  2. 载荷 w9：把页3 的 0xD1143927 块换成"指向直方图元素"的 0xD1073927 块；
  3. vu2+0x1B5FD6：`movs r1,#0` -> `movs r1,#1`（跳过路径不再主动关直方图）。

用法：python tools\\reinject.py
"""
import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "ram"))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import ram_dualhud as R  # noqa: E402
import a7c_uxc_dual as U  # noqa: E402
from payload_dup import PAYLOAD_OFF, PAYLOAD_LEN, parse_rec  # noqa: E402

SCRATCH_OFF = 0x1468C00
WID_MASTER = 0xD1073927
GATE_OFF = 0x1B5FD6
TARGET_W9 = 9


def main():
    pid = R.pid()
    lib = R.module_base(pid, "libObj.so")
    vu2 = R.module_base(pid, "viewUnified2.so")
    if not lib or not vu2:
        raise SystemExit("库基址拿不到：libObj=%r vu2=%r" % (lib, vu2))
    print("pid=%d libObj=0x%08X vu2=0x%08X" % (pid, lib, vu2))

    # 1) arm
    sc = lib + SCRATCH_OFF
    cur = struct.unpack("<I", R.read_mem(pid, sc, 4))[0]
    if cur != 1:
        R.write_mem(pid, sc, struct.pack("<I", 1))
    back = struct.unpack("<I", R.read_mem(pid, sc, 4))[0]
    print("[1] arm: %d -> %d  %s" % (cur, back, "OK" if back == 1 else "失败！"))

    # 2) 载荷 w9 换成直方图母版块
    rec_h, _ = U.extract(U.UXC.read_bytes(), U.SLOT_HIST)
    _, _, _, pairs_h = parse_rec(rec_h)
    hist_block = None
    for o, e in pairs_h:
        w = rec_h[o:e]
        if len(w) == 60 and struct.unpack_from("<I", w, 4)[0] == WID_MASTER:
            hist_block = w
            break
    if hist_block is None:
        raise SystemExit("uxc 里找不到直方图母版块")

    base = lib + PAYLOAD_OFF
    data = R.read_mem(pid, base, PAYLOAD_LEN)
    if len(data) != PAYLOAD_LEN:
        raise SystemExit("载荷读不全（%d B）——模块可能还没 on" % len(data))
    rec = data[4:]
    _tbl, _w_end, _cnt, pairs = parse_rec(rec)
    o, e = pairs[TARGET_W9]
    if e - o != 60:
        raise SystemExit("w%d 不是 60 B（%d B）" % (TARGET_W9, e - o))
    addr = base + 4 + o
    before = R.read_mem(pid, addr, 60)
    if before == hist_block:
        print("[2] 载荷 w9: 已是直方图母版块，跳过")
    else:
        R.write_mem(pid, addr, hist_block)
        after = R.read_mem(pid, addr, 60)
        print("[2] 载荷 w%d @0x%08X: 母版 0x%08X -> 0x%08X  元素 0x%08X  回读%s"
              % (TARGET_W9, addr,
                 struct.unpack_from("<I", before, 4)[0],
                 struct.unpack_from("<I", after, 4)[0],
                 struct.unpack_from("<I", after, 56)[0],
                 "一致" if after == hist_block else "不一致！"))

    # 3) 跳过路径的 r1
    g = vu2 + GATE_OFF
    ob = R.read_mem(pid, g, 2)
    print("[3] vu2+0x%X 原字节 %s" % (GATE_OFF, ob.hex()))
    if ob == bytes.fromhex("0121"):
        print("    已是 movs r1,#1，跳过")
    elif ob == bytes.fromhex("0021"):
        R.write_mem(pid, g, bytes.fromhex("0121"))
        nb = R.read_mem(pid, g, 2)
        print("    写入 0121 回读 %s  %s" % (nb.hex(), "OK" if nb == bytes.fromhex("0121") else "失败！"))
    else:
        print("    !! 字节不是预期值（既不是 0021 也不是 0121），不动，请人工确认")

    # 汇总
    d = R.read_mem(pid, sc, 32)
    arm, hits, swap_hits, plen, flags, mode = struct.unpack_from("<6I", d, 0)
    print("\n汇总: arm=%d 钩子=%d 换指针=%d 载荷长=%d flags=0x%X mode=%d"
          % (arm, hits, swap_hits, plen, flags, mode))


if __name__ == "__main__":
    main()