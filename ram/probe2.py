"""E3 观测探针的装机/读账/还原。

子命令：
  install   --scratch 0xADDR   填占位 -> 校验洞穴全零 -> 挂钩 -> 写代码 -> 回读
  status                       只读：打印计数与 16 个槽（rec_ptr / lr / 数据指针）
  restore                      还原：入口写回 b0 b5 00 af，洞穴与便签清零

安全约束（照 docs/07）：
  * 只写 /proc/<pid>/mem，不碰任何文件或分区
  * 入口 4 字节写前必须等于原厂 b0 b5 00 af，否则拒绝
  * 洞穴 106 B 必须是全零，否则拒绝
  * 写后逐字节回读比对；不一致立即报错并给出 restore 指引
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import ram_dualhud as R  # noqa: E402

MODULE = "libObj.so"
ENTRY_OFF = 0x00861120
CAVE_OFF = 0x011919D2
ENTRY_ORIG = bytes.fromhex("b0b500af")

PROBE = os.path.join(R.ROOT, "out", "probe_resid5.bin")
SCR_MARK = (0xDEAD0004).to_bytes(4, "little")
T1_MARK = (0xDEAD0001).to_bytes(4, "little")
T2_MARK = (0xDEAD0002).to_bytes(4, "little")
T3_MARK = (0xDEAD0003).to_bytes(4, "little")


def target(base):
    pid = R.pid()
    if not pid:
        raise SystemExit("拿不到 pid（相机没连上？）")
    mod = R.module_base(pid, MODULE)
    if not mod:
        raise SystemExit("拿不到 %s 基址" % MODULE)
    return pid, mod


def build_payload(base, scratch):
    code = bytearray(open(PROBE, "rb").read())
    for mark, val in ((SCR_MARK, scratch),
                      (T1_MARK, base + 0x854790 | 1),
                      (T2_MARK, base + 0x854946 | 1),
                      (T3_MARK, base + 0x85E27C | 1)):
        n = code.count(mark)
        if n != 1:
            raise SystemExit("占位常量 %s 出现 %d 次（应为 1）" % (mark.hex(), n))
        i = code.index(mark)
        code[i:i + 4] = val.to_bytes(4, "little")
    return bytes(code)


def b_w(src, dst):
    """Thumb-2 b.w 编码（32 位，2 字节对齐）。"""
    off = dst - (src + 4)
    if off % 2 or not (-(1 << 24) <= off < (1 << 24)):
        raise SystemExit("b.w 距离非法: %#x -> %#x (%d)" % (src, dst, off))
    s = 1 if off < 0 else 0
    imm = abs(off)
    i1 = (imm >> 23) & 1
    i2 = (imm >> 22) & 1
    imm10 = (imm >> 12) & 0x3FF
    imm11 = (imm >> 1) & 0x7FF
    j1 = 1 - (i1 ^ s)
    j2 = 1 - (i2 ^ s)
    hw1 = 0xF000 | (s << 10) | imm10
    hw2 = 0x9000 | (j1 << 13) | (j2 << 11) | imm11
    return hw1.to_bytes(2, "little") + hw2.to_bytes(2, "little")


def cmd_install(args):
    pid, base = target(base=None)
    scratch = int(args.scratch, 0)
    cave = base + CAVE_OFF
    entry = base + ENTRY_OFF
    code = build_payload(base, scratch)

    print("pid=%d  %s 基址=%#x" % (pid, MODULE, base))
    print("入口 %#x   洞穴 %#x   (%d B)   便签 %#x" % (entry, cave, len(code), scratch))

    cur = R.read_mem(pid, entry, 4)
    if cur != ENTRY_ORIG:
        raise SystemExit("入口现值 %s != 原厂 %s，拒绝挂钩" % (cur.hex(), ENTRY_ORIG.hex()))
    print("入口校验: %s  与原厂一致" % cur.hex())

    hole = R.read_mem(pid, cave, len(code))
    if hole != b"\x00" * len(code):
        raise SystemExit("洞穴非全零（前 16 B: %s），拒绝写入" % hole[:16].hex())
    print("洞穴校验: %d B 全零" % len(code))

    note = R.read_mem(pid, scratch, 0x200)
    if note != b"\x00" * 0x200:
        raise SystemExit("便签非全零（前 16 B: %s），换一个地址" % note[:16].hex())
    print("便签校验: 0x200 B 全零")

    if args.dry_run:
        print("dry-run：未写入")
        return

    R.write_mem(pid, cave, code)
    back = R.read_mem(pid, cave, len(code))
    if back != code:
        raise SystemExit("代码回读不一致！立刻 restore")
    print("代码写入并回读一致")

    hook = b_w(entry, cave)
    print("挂钩编码 %s  (%#x -> %#x, %d B)" % (hook.hex(), entry, cave, cave - entry))
    R.write_mem(pid, entry, hook)
    back = R.read_mem(pid, entry, 4)
    if back != hook:
        raise SystemExit("挂钩回读不一致！立刻 restore")
    print("挂钩回读一致 %s" % back.hex())
    print("\n探针已装。等几秒后跑 status 读账。")


def cmd_status(args):
    pid, base = target(base=None)
    scratch = int(args.scratch, 0)
    entry = base + ENTRY_OFF
    hook = R.read_mem(pid, entry, 4)
    print("pid=%d  %s 基址=%#x  便签=%#x" % (pid, MODULE, base, scratch))
    print("入口 4 B: %s  (%s)" % (hook.hex(), "原厂" if hook == ENTRY_ORIG else "已挂钩"))
    data = R.read_mem(pid, scratch, 0x200)
    total = int.from_bytes(data[0:4], "little")
    print("总调用=%d" % total)

    # v5 账本：16 槽 × 12 B (res_id, lr, rec_ptr)，探针本身不解引用
    rows = []
    for i in range(16):
        o = 0x40 + i * 12
        rid = int.from_bytes(data[o:o + 4], "little")
        lr = int.from_bytes(data[o + 4:o + 8], "little")
        rec = int.from_bytes(data[o + 8:o + 12], "little")
        if rid or rec:
            rows.append((i, rid, lr, rec))
    if not rows:
        print("环形缓冲仍为空（探针可能还没被调用，先在相机上按 DISP/MENU）")
        return
    print("采样 %d 条（环形最近 16 次）：" % len(rows))
    for i, rid, lr, rec in rows:
        print("  槽%02d res_id=%#010x  lr=%+#x  rec_ptr=%#010x"
              % (i, rid, lr - base if lr else 0, rec))

    # 主机侧试探 rec_ptr 是否可读（读不了只会报错，绝不会伤目标进程）
    prints = {0x9A0: "0x29 (水平仪)", 0x9FF: "0x2a (直方图)"}
    print("\nrec_ptr 可读性 + 记录头核对（uxc: 0x29 -> w_end 0x9a0/r_len 0xae1；0x2a -> 0x9ff/0xb4c）：")
    seen = {}
    for i, rid, lr, rec in rows:
        if rec in seen:
            continue
        hdr = R.read_mem(pid, rec, 0x24) if rec else b""
        if len(hdr) < 0x24:
            seen[rec] = "读不到（%d B，多半不是可读指针）" % len(hdr)
            print("  rec_ptr=%#010x  %s" % (rec, seen[rec]))
            continue
        tbl = int.from_bytes(hdr[0x18:0x1C], "little")
        w_end = int.from_bytes(hdr[0x1C:0x20], "little")
        r_len = int.from_bytes(hdr[0x20:0x24], "little")
        tag = prints.get(w_end, "未对上")
        seen[rec] = "%s (tbl=%#x w_end=%#x r_len=%#x)" % (tag, tbl, w_end, r_len)
        print("  rec_ptr=%#010x  %s" % (rec, seen[rec]))

    print("\n按 res_id 汇总：")
    agg = {}
    for i, rid, lr, rec in rows:
        agg.setdefault(rid, set()).add(seen.get(rec))
    for rid, tags in agg.items():
        for t in sorted({str(x) for x in tags}):
            print("  res_id=%#010x -> %s" % (rid, t))


def cmd_restore(args):
    pid, base = target(base=None)
    scratch = int(args.scratch, 0)
    cave = base + CAVE_OFF
    entry = base + ENTRY_OFF
    code_len = len(open(PROBE, "rb").read())
    R.write_mem(pid, entry, ENTRY_ORIG)
    back = R.read_mem(pid, entry, 4)
    print("入口回写 %s -> 回读 %s  %s" % (ENTRY_ORIG.hex(), back.hex(),
                                          "OK" if back == ENTRY_ORIG else "失败"))
    R.write_mem(pid, cave, b"\x00" * code_len)
    back = R.read_mem(pid, cave, code_len)
    print("洞穴清零 %d B  %s" % (code_len, "OK" if back == b"\x00" * code_len else "失败"))
    R.write_mem(pid, scratch, b"\x00" * 0x200)
    back = R.read_mem(pid, scratch, 0x200)
    print("便签清零 0x200 B  %s" % ("OK" if back == b"\x00" * 0x200 else "失败"))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["install", "status", "restore"])
    ap.add_argument("--scratch", default=None, help="rw-p 便签基址（install/status/restore 都要）")
    ap.add_argument("--dry-run", action="store_true", help="install 时只做前置校验，不写")
    args = ap.parse_args()
    if not args.scratch and args.cmd != "install":
        raise SystemExit("status/restore 需要 --scratch")
    if not args.scratch:
        raise SystemExit("install 需要 --scratch")
    {"install": cmd_install, "status": cmd_status, "restore": cmd_restore}[args.cmd](args)


if __name__ == "__main__":
    main()

