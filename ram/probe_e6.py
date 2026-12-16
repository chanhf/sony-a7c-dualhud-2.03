"""E6 观测桩：挂在 libObj 0x5E979A 的 `bl 0x610648`（按 id 取记录）上，只记账不改数据。

记账内容（每次查询一条，16 字节）：
  [0] 请求的 id
  [4] 句柄地址
  [8] 句柄[0] = 记录数据指针（不做解引用）
  [12] 保留

子命令：
  install [--scratch ADDR] [--dry-run]
  status  [--scratch ADDR] [--n 16]
  restore [--scratch ADDR]
"""
import argparse
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import ram_dualhud as R  # noqa: E402

LO = "libObj.so"
CAVE_OFF = 0x011919D2
SITE_OFF = 0x5E979A
SITE_ORIG = bytes.fromhex("26f055ff")   # bl 0x610648
SITE_NEW = bytes.fromhex("a8f31ad9")    # bl 0x011919d2（洞穴）
SCRATCH_OFF = 0x1468000                 # libObj .bss 内 128 KB 零区
SCRATCH_SIZE = 0x400
PROBE = os.path.join(R.ROOT, "out", "probe_rec.bin")
MARK = (0xDEAD0007).to_bytes(4, "little")


def ctx():
    pid = R.pid()
    if not pid:
        raise SystemExit("拿不到 pid")
    lo = R.module_base(pid, LO)
    if not lo:
        raise SystemExit("拿不到 libObj 基址")
    return pid, lo


def build(scratch):
    code = bytearray(open(PROBE, "rb").read())
    n = code.count(MARK)
    if n != 2:
        raise SystemExit("占位出现 %d 次（应为 2）" % n)
    i = code.find(MARK)
    while i >= 0:
        code[i:i + 4] = scratch.to_bytes(4, "little")
        i = code.find(MARK, i + 4)
    return bytes(code)


def cmd_install(args):
    pid, lo = ctx()
    cave = lo + CAVE_OFF
    site = lo + SITE_OFF
    scratch = int(args.scratch, 0) if args.scratch else lo + SCRATCH_OFF
    code = build(scratch)

    print("pid=%d  libObj=%#x" % (pid, lo))
    print("补丁点 %#x  洞穴 %#x（桩 %d B）  便签 %#x" % (site, cave, len(code), scratch))

    cur = R.read_mem(pid, site, 4)
    if cur != SITE_ORIG:
        raise SystemExit("补丁点现值 %s != 原值 %s，拒绝改写" % (cur.hex(), SITE_ORIG.hex()))
    print("补丁点校验通过（bl 0x610648）")

    hole = R.read_mem(pid, cave, len(code))
    if hole != b"\x00" * len(code):
        raise SystemExit("洞穴非全零: %s" % hole[:16].hex())
    print("洞穴校验: %d B 全零" % len(code))

    sc = R.read_mem(pid, scratch, SCRATCH_SIZE)
    if sc != b"\x00" * SCRATCH_SIZE:
        raise SystemExit("便签非全零: %s" % sc[:16].hex())
    print("便签校验: %#x B 全零" % SCRATCH_SIZE)

    if args.dry_run:
        print("dry-run：未写入")
        return

    R.write_mem(pid, cave, code)
    if R.read_mem(pid, cave, len(code)) != code:
        raise SystemExit("桩回读不一致！立刻 restore")
    print("桩写入并回读一致")

    R.write_mem(pid, site, SITE_NEW)
    if R.read_mem(pid, site, 4) != SITE_NEW:
        raise SystemExit("补丁点回读不一致！立刻 restore")
    print("补丁点改写并回读一致 -> bl 洞穴")
    print("\n已生效。请在相机上切到水平仪档，让版式重建，然后跑 status。")


def cmd_status(args):
    pid, lo = ctx()
    scratch = int(args.scratch, 0) if args.scratch else lo + SCRATCH_OFF
    site = R.read_mem(pid, lo + SITE_OFF, 4)
    print("pid=%d  补丁点 = %s  (%s)" % (pid, site.hex(), "已挂钩" if site == SITE_NEW else "未挂钩"))
    blk = R.read_mem(pid, scratch, SCRATCH_SIZE)
    if len(blk) != SCRATCH_SIZE:
        raise SystemExit("便签读不全")
    cnt = struct.unpack_from("<I", blk, 0)[0]
    print("查询计数=%d" % cnt)
    n = min(args.n, 32)
    for i in range(n):
        rid, h, p, _ = struct.unpack_from("<IIII", blk, 0x10 + i * 16)
        if rid == 0 and h == 0 and p == 0:
            continue
        print("  [%2d] id=%#010x  句柄=%#010x  记录指针=%#010x" % (i, rid, h, p))


def cmd_restore(args):
    pid, lo = ctx()
    cave = lo + CAVE_OFF
    scratch = int(args.scratch, 0) if args.scratch else lo + SCRATCH_OFF
    code_len = len(open(PROBE, "rb").read())
    R.write_mem(pid, lo + SITE_OFF, SITE_ORIG)
    back = R.read_mem(pid, lo + SITE_OFF, 4)
    print("补丁点回写 %s -> %s  %s" % (SITE_ORIG.hex(), back.hex(), "OK" if back == SITE_ORIG else "失败"))
    R.write_mem(pid, cave, b"\x00" * code_len)
    print("洞穴清零 %d B  %s" % (code_len, "OK" if R.read_mem(pid, cave, code_len) == b"\x00" * code_len else "失败"))
    R.write_mem(pid, scratch, b"\x00" * SCRATCH_SIZE)
    print("便签清零 %#x B  %s" % (SCRATCH_SIZE, "OK" if R.read_mem(pid, scratch, 0x20) == b"\x00" * 0x20 else "失败"))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["install", "status", "restore"])
    ap.add_argument("--scratch", default=None)
    ap.add_argument("--n", type=int, default=8)
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()
    {"install": cmd_install, "status": cmd_status, "restore": cmd_restore}[args.cmd](args)


if __name__ == "__main__":
    main()
