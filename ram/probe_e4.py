"""E4 探针：把 viewUnified2.so 虚表槽里的 thunk 指针换成本地桩（记录 lr），可还原。

挂钩点（可写段 .data.rel.ro，运行期 vaddr 相对 viewUnified2 基址）：
  0xB125AC  槽 -> thunk 0x2499E9（返回 0x02008029，DISP Mode 4 水平仪）
  0xB125B0  槽 -> thunk 0x249A01（同上，相邻槽）
  0xB1244C  槽 -> thunk 0x248F69（返回 0x0200802a，直方图）

桩代码放 libObj.so 的零填充洞穴（offset 0x11919D2），值 = cave|1。
因为改的是"指针"而非"函数入口"，不受 b.w ±16MB 限制——这是本方案能成立的关键。

子命令：
  install --slot 0xb125ac --scratch 0xADDR
  status  --scratch 0xADDR
  restore --slot 0xb125ac --scratch 0xADDR
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import ram_dualhud as R  # noqa: E402

VU = "viewUnified2.so"
LO = "libObj.so"
CAVE_OFF = 0x011919D2
PROBE = os.path.join(R.ROOT, "out", "probe_lr.bin")
SCR_MARK = (0xDEAD0004).to_bytes(4, "little")

# 槽 -> 该槽原本应指向的 thunk（相对 viewUnified2 基址，含 Thumb 位）
SLOTS = {
    0xB125AC: 0x2499E9,
    0xB125B0: 0x249A01,
    0xB1244C: 0x248F69,
}


def ctx():
    pid = R.pid()
    if not pid:
        raise SystemExit("拿不到 pid")
    vu = R.module_base(pid, VU)
    lo = R.module_base(pid, LO)
    if not vu or not lo:
        raise SystemExit("拿不到模块基址")
    return pid, vu, lo


def build(scratch):
    code = bytearray(open(PROBE, "rb").read())
    n = code.count(SCR_MARK)
    if n != 1:
        raise SystemExit("占位常量出现 %d 次（应为 1）" % n)
    i = code.index(SCR_MARK)
    code[i:i + 4] = scratch.to_bytes(4, "little")
    return bytes(code)


def cmd_install(args):
    pid, vu, lo = ctx()
    slot = int(args.slot, 0)
    scratch = int(args.scratch, 0)
    cave = lo + CAVE_OFF
    want = SLOTS[slot]
    code = build(scratch)

    print("pid=%d  viewUnified2=%#x  libObj=%#x" % (pid, vu, lo))
    print("槽 %#x 应指向 viewUnified2+%#x = %#x" % (slot, want, vu + want))
    print("洞穴 %#x  桩 %d B  便签 %#x" % (cave, len(code), scratch))

    cur = R.read_mem(pid, vu + slot, 4)
    if len(cur) != 4:
        raise SystemExit("槽读数失败")
    got = int.from_bytes(cur, "little")
    if got != vu + want:
        raise SystemExit("槽现值 %#x != 期望 %#x，拒绝改写" % (got, vu + want))
    print("槽校验通过: %#x" % got)

    hole = R.read_mem(pid, cave, len(code))
    if hole != b"\x00" * len(code):
        raise SystemExit("洞穴非全零（前 16 B: %s），拒绝写入" % hole[:16].hex())
    print("洞穴校验: %d B 全零" % len(code))

    note = R.read_mem(pid, scratch, 0xC0)
    if note != b"\x00" * 0xC0:
        raise SystemExit("便签非全零（前 16 B: %s）" % note[:16].hex())
    print("便签校验: 0xC0 B 全零")

    if args.dry_run:
        print("dry-run：未写入")
        return

    R.write_mem(pid, cave, code)
    back = R.read_mem(pid, cave, len(code))
    if back != code:
        raise SystemExit("桩代码回读不一致！立刻 restore")
    print("桩代码写入并回读一致")

    val = (cave | 1).to_bytes(4, "little")
    R.write_mem(pid, vu + slot, val)
    back = R.read_mem(pid, vu + slot, 4)
    if back != val:
        raise SystemExit("槽回读不一致！立刻 restore")
    print("槽改写并回读一致 -> %#x" % (cave | 1))
    print("\n已挂钩。请在相机上按 DISP 切档，然后跑 status。")


def cmd_status(args):
    pid, vu, lo = ctx()
    slot = int(args.slot, 0)
    scratch = int(args.scratch, 0)
    cur = R.read_mem(pid, vu + slot, 4)
    got = int.from_bytes(cur, "little") if len(cur) == 4 else 0
    print("pid=%d  槽 %#x = %#x  (%s)" % (pid, slot, got,
          "已指向洞穴" if got == (lo + CAVE_OFF | 1) else "仍是 thunk %#x" % got))
    data = R.read_mem(pid, scratch, 0xC0)
    total = int.from_bytes(data[0:4], "little")
    print("调用计数=%d" % total)
    if total == 0:
        print("计数为 0：探针还没被调用，先在相机上按 DISP/MENU")
        return
    agg = {}
    for i in range(32):
        lr = int.from_bytes(data[0x40 + i * 4:0x44 + i * 4], "little")
        if lr:
            agg[lr] = agg.get(lr, 0) + 1
    print("环形缓冲里的 lr（%d 个不同值，最多 32 条采样）：" % len(agg))
    for lr, n in sorted(agg.items(), key=lambda kv: -kv[1]):
        where = []
        if vu <= lr < vu + 0x1000000:
            where.append("vu%+#x" % (lr - vu))
        if lo <= lr < lo + 0x2000000:
            where.append("lo%+#x" % (lr - lo))
        print("  lr=%#010x  次数=%d  %s" % (lr, n, " ".join(where) or "其他模块"))


def cmd_restore(args):
    pid, vu, lo = ctx()
    slot = int(args.slot, 0)
    scratch = int(args.scratch, 0)
    want = SLOTS[slot]
    code_len = len(open(PROBE, "rb").read())
    cave = lo + CAVE_OFF

    val = (vu + want).to_bytes(4, "little")
    R.write_mem(pid, vu + slot, val)
    back = R.read_mem(pid, vu + slot, 4)
    print("槽回写 %#x -> 回读 %s  %s" % (vu + want, back.hex(),
                                        "OK" if back == val else "失败"))
    R.write_mem(pid, cave, b"\x00" * code_len)
    back = R.read_mem(pid, cave, code_len)
    print("洞穴清零 %d B  %s" % (code_len, "OK" if back == b"\x00" * code_len else "失败"))
    R.write_mem(pid, scratch, b"\x00" * 0xC0)
    back = R.read_mem(pid, scratch, 0xC0)
    print("便签清零 0xC0 B  %s" % ("OK" if back == b"\x00" * 0xC0 else "失败"))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["install", "status", "restore"])
    ap.add_argument("--slot", default="0xb125ac")
    ap.add_argument("--scratch", required=True)
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()
    {"install": cmd_install, "status": cmd_status, "restore": cmd_restore}[args.cmd](args)


if __name__ == "__main__":
    main()
