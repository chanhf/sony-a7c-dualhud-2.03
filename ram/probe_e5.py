"""E5：把虚表 +0x24 槽指向门控桩 —— 只有"建版式"那一处看到 0x0200802a，其余仍是 0x02008029。

与 probe_e4 的差别只在桩代码与占位常量：
  probe_lr.bin   记录 lr（诊断）
  probe_gate.bin 门控返回（实验本体）

子命令：
  install --slot 0xb125ac
  restore --slot 0xb125ac
  show    --slot 0xb125ac         只读：打印槽现值与洞穴前 40 字节
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import ram_dualhud as R  # noqa: E402

VU = "viewUnified2.so"
LO = "libObj.so"
CAVE_OFF = 0x011919D2
TARGET_LR_OFF = 0x5EEEB8          # lr=+0x5EEEB9（带 Thumb 位），去位后与此比较
PROBE = os.path.join(R.ROOT, "out", "probe_gate.bin")
MARK_LR = (0xDEAD0005).to_bytes(4, "little")

SLOTS = {0xB125AC: 0x2499E9, 0xB125B0: 0x249A01}


def ctx():
    pid = R.pid()
    if not pid:
        raise SystemExit("拿不到 pid")
    vu, lo = R.module_base(pid, VU), R.module_base(pid, LO)
    if not vu or not lo:
        raise SystemExit("拿不到模块基址")
    return pid, vu, lo


def build(lo):
    code = bytearray(open(PROBE, "rb").read())
    n = code.count(MARK_LR)
    if n != 1:
        raise SystemExit("占位 %s 出现 %d 次（应为 1）" % (MARK_LR.hex(), n))
    i = code.index(MARK_LR)
    code[i:i + 4] = (lo + TARGET_LR_OFF).to_bytes(4, "little")
    return bytes(code)


def cmd_install(args):
    pid, vu, lo = ctx()
    slot = int(args.slot, 0)
    cave = lo + CAVE_OFF
    want = SLOTS[slot]
    code = build(lo)

    print("pid=%d  viewUnified2=%#x  libObj=%#x" % (pid, vu, lo))
    print("槽 %#x  期望现值 %#x   门控目标 lr=%#x" % (slot, vu + want, lo + TARGET_LR_OFF))
    print("洞穴 %#x  桩 %d B" % (cave, len(code)))

    cur = R.read_mem(pid, vu + slot, 4)
    got = int.from_bytes(cur, "little") if len(cur) == 4 else None
    if got != vu + want:
        raise SystemExit("槽现值 %r != 期望 %#x，拒绝改写" % (got, vu + want))
    print("槽校验通过")

    hole = R.read_mem(pid, cave, len(code))
    if hole != b"\x00" * len(code):
        raise SystemExit("洞穴非全零（前 16 B: %s），先 restore" % hole[:16].hex())
    print("洞穴校验: %d B 全零" % len(code))

    if args.dry_run:
        print("dry-run：未写入")
        return

    R.write_mem(pid, cave, code)
    if R.read_mem(pid, cave, len(code)) != code:
        raise SystemExit("桩回读不一致！立刻 restore")
    print("桩写入并回读一致")

    val = (cave | 1).to_bytes(4, "little")
    R.write_mem(pid, vu + slot, val)
    if R.read_mem(pid, vu + slot, 4) != val:
        raise SystemExit("槽回读不一致！立刻 restore")
    print("槽改写并回读一致 -> %#x" % (cave | 1))
    print("\n已生效。请在相机上切到水平仪档（或切走再切回）以重建版式。")


def cmd_restore(args):
    pid, vu, lo = ctx()
    slot = int(args.slot, 0)
    cave = lo + CAVE_OFF
    code_len = len(open(PROBE, "rb").read())
    val = (vu + SLOTS[slot]).to_bytes(4, "little")
    R.write_mem(pid, vu + slot, val)
    back = R.read_mem(pid, vu + slot, 4)
    print("槽回写 %#x -> %s  %s" % (vu + SLOTS[slot], back.hex(), "OK" if back == val else "失败"))
    R.write_mem(pid, cave, b"\x00" * code_len)
    back = R.read_mem(pid, cave, code_len)
    print("洞穴清零 %d B  %s" % (code_len, "OK" if back == b"\x00" * code_len else "失败"))


def cmd_show(args):
    pid, vu, lo = ctx()
    slot = int(args.slot, 0)
    cur = R.read_mem(pid, vu + slot, 4)
    got = int.from_bytes(cur, "little") if len(cur) == 4 else 0
    cave = lo + CAVE_OFF
    print("槽 %#x = %#x  (%s)" % (slot, got, "指向洞穴" if got == (cave | 1) else "thunk %#x" % got))
    print("洞穴前 40 B: %s" % R.read_mem(pid, cave, 40).hex())


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["install", "restore", "show"])
    ap.add_argument("--slot", default="0xb125ac")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()
    {"install": cmd_install, "restore": cmd_restore, "show": cmd_show}[args.cmd](args)


if __name__ == "__main__":
    main()
