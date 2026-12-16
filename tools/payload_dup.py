"""联机：在内存载荷里把页3 的某块 60 B 母版模板换成"指向直方图元素"的 D1073927 块。

只改内存（模块 on 时写入的载荷副本），断电即恢复；--restore 可写回原块。

用法：
  python tools\\payload_dup.py            # 看现状（页3 每块模板的元素）
  python tools\\payload_dup.py --swap 9   # 把 w9 换成 D1073927 + 直方图元素
  python tools\\payload_dup.py --restore 9
"""
import argparse
import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "ram"))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import ram_dualhud as R  # noqa: E402
import a7c_uxc_dual as U  # noqa: E402

PAYLOAD_OFF = 0x1468000
PAYLOAD_LEN = 0xB24
WID_MASTER = 0xD1073927


def parse_rec(rec):
    tbl = struct.unpack_from("<I", rec, 0x18)[0]
    w_end = struct.unpack_from("<I", rec, 0x1C)[0]
    cnt = rec[tbl]
    offs = [tbl + o for o in struct.unpack_from("<%dH" % cnt, rec, tbl + 1)]
    ends = offs[1:] + [w_end]
    return tbl, w_end, cnt, list(zip(offs, ends))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--swap", type=int, default=None)
    ap.add_argument("--restore", type=int, default=None)
    ap.add_argument("--el-block", type=int, default=None, help="只改这个块的元素 id（不改块本身）")
    ap.add_argument("--element", type=lambda s: int(s, 0), default=None)
    a = ap.parse_args()

    # 直方图页那块（唯一，+4=D1073927，元素=直方图）
    rec_h, _ = U.extract(U.UXC.read_bytes(), U.SLOT_HIST)
    _, _, _, pairs = parse_rec(rec_h)
    hist_block = None
    for o, e in pairs:
        w = rec_h[o:e]
        if len(w) == 60 and struct.unpack_from("<I", w, 4)[0] == WID_MASTER:
            hist_block = w
            break
    if hist_block is None:
        raise SystemExit("uxc 里找不到直方图母版块")
    print("直方图块: " + hist_block.hex())

    pid = R.pid()
    lib = R.module_base(pid, "libObj.so")
    base = lib + PAYLOAD_OFF
    data = R.read_mem(pid, base, PAYLOAD_LEN)
    if len(data) != PAYLOAD_LEN:
        raise SystemExit("载荷读不全")
    rec = data[4:]
    tbl, w_end, cnt, pairs = parse_rec(rec)
    print("pid=%d libObj=0x%08X 载荷=0x%08X cnt=%d w_end=0x%X"
          % (pid, lib, base, cnt, w_end))
    for i, (o, e) in enumerate(pairs):
        w = rec[o:e]
        if len(w) != 60:
            continue
        mid = struct.unpack_from("<I", w, 4)[0]
        print("  w%-2d off=0x%03X +4=0x%08X 元素=0x%08X"
              % (i, o, mid, struct.unpack_from("<I", w, 56)[0]))

    idx = a.swap if a.swap is not None else a.restore
    if a.element is not None:
        if a.el_block is None:
            raise SystemExit("--element 需要配合 --el-block <块号>")
        e_addr = base + 4 + pairs[a.el_block][0] + 56
        ob = R.read_mem(pid, e_addr, 4)
        R.write_mem(pid, e_addr, struct.pack("<I", a.element & 0xFFFFFFFF))
        nb = R.read_mem(pid, e_addr, 4)
        print("\nw%d 元素 id @0x%08X: %s -> %s  回读 %s %s"
              % (a.el_block, e_addr, ob.hex(), struct.pack("<I", a.element).hex(), nb.hex(),
                 "一致" if nb == struct.pack("<I", a.element) else "不一致！"))
        return
    if idx is None:
        return
    if idx >= len(pairs):
        raise SystemExit("块号越界")
    o, e = pairs[idx]
    if e - o != 60:
        raise SystemExit("w%d 不是 60 B 块（%d B），不动" % (idx, e - o))
    cur = rec[o:e]
    addr = base + 4 + o
    if a.swap is not None:
        new = hist_block
    else:
        # 还原：从 uxc 的页3 记录取回原块
        rec_l, _ = U.extract(U.UXC.read_bytes(), U.SLOT_LEVEL)
        _, _, _, pl = parse_rec(rec_l)
        o2, e2 = pl[idx]
        new = rec_l[o2:e2]
    R.write_mem(pid, addr, new)
    back = R.read_mem(pid, addr, 60)
    print("\n写 0x%08X（w%d）:" % (addr, idx))
    print("  原: " + cur.hex())
    print("  新: " + new.hex())
    print("  回读%s" % ("一致" if back == new else "不一致！读回 " + back.hex()))


if __name__ == "__main__":
    main()