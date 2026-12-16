"""PAS_Histogram::cast 入口计数桩。

判定：页 3（mode 4）上直方图控件到底有没有被创建。
  * 页 2 计数必然跳增（直方图在）
  * 页 3 若 0 ⇒ 控件从未创建（标签路径没走到）
  * 页 3 若 >0 ⇒ 控件建了，但没数据/没尺寸

改动范围：vu2 0x831AD0 起 8 字节换跳板；桩写进 libObj 洞穴；计数写进便签。
未动任何系统分区。restore 写回 8 字节原值并清洞穴/便签。

用法：python probe_hcast.py build|install|status|restore [--dry-run]
"""
import argparse
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ram_dualhud as R
import ground as G

sys.path.insert(0, os.path.join(R.ROOT, "tools"))
from asm_check import assemble, check  # noqa: E402

VU2_ENTRY = 0x831AD0
ENTRY_ORIG = bytes.fromhex("b0b50546074c00af")
LIT_OFF = 0x831AF4
RESUME = 0x831AD8

CAVE_OFF = 0x01193800
CAVE_MAX = 0x80
SCR_OFF = 0x1469000        # 与 probe_e7 的便签（0x1468000）分开，避免互相覆盖
PH_X, PH_SCR, PH_RET = 0xDEAD0071, 0xDEAD0072, 0xDEAD0073
STUB = os.path.join(R.ROOT, "out", "probe_hcast.bin")
RESTORE_FILE = os.path.join(R.ROOT, "out", "probe_hcast.orig")

THUMB_LDR_PC = bytes.fromhex("dff800f0")   # ldr.w pc, [pc, #0]


def x_const():
    return struct.unpack_from("<I", open(os.path.join(R.ROOT, "fw", "viewUnified2.so"), "rb").read(), LIT_OFF)[0]


def build():
    code = assemble(os.path.join(R.ROOT, "src", "probe_hcast.S"), CAVE_OFF)
    insns, probs = check(code, CAVE_OFF)
    for ph in (PH_X, PH_SCR, PH_RET):
        if code.find(struct.pack("<I", ph)) < 0:
            probs.append("占位 %#x 缺失" % ph)
    if len(code) > CAVE_MAX:
        probs.append("桩超长 %d > %d" % (len(code), CAVE_MAX))
    if probs:
        raise SystemExit("构建失败: %s" % probs)
    open(STUB, "wb").write(code)
    print("桩 %d B（%d 条指令）；X 常量 = %#x" % (len(code), len(insns), x_const()))
    return code


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["build", "install", "status", "restore"])
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()
    code = build()
    if a.cmd == "build":
        return

    p = R.pid()
    obj, vu2 = G.base_of(p, "libObj.so"), G.base_of(p, "viewUnified2.so")
    if not obj or not vu2:
        raise SystemExit("模块基址读取失败")
    entry, cave, scr = vu2 + VU2_ENTRY, obj + CAVE_OFF, obj + SCR_OFF
    print("pid=%d libObj=%#x vu2=%#x" % (p, obj, vu2))
    print("入口 %#x  洞穴 %#x  便签 %#x" % (entry, cave, scr))

    cur8 = R.read_mem(p, entry, 8)
    hooked = cur8[:4] == THUMB_LDR_PC and struct.unpack("<I", cur8[4:])[0] == (cave | 1)
    print("入口现值 %s  %s" % (cur8.hex(), "已挂钩" if hooked else "未挂钩"))

    if a.cmd == "status":
        if not hooked:
            print("（未挂钩，无计数）")
            return
        print("cast 累计调用 = %d" % struct.unpack("<I", R.read_mem(p, scr, 4))[0])
        return

    if a.cmd == "restore":
        if not hooked:
            raise SystemExit("未挂钩，无需还原")
        if a.dry_run:
            print("[dry-run] 将写回 %s" % ENTRY_ORIG.hex())
            return
        orig = open(RESTORE_FILE, "rb").read() if os.path.exists(RESTORE_FILE) else ENTRY_ORIG
        R.write_verify(p, entry, orig)
        R.write_verify(p, cave, bytes(len(code)))
        R.write_verify(p, scr, bytes(4))
        print("已还原。入口 =", R.read_mem(p, entry, 8).hex())
        return

    if hooked:
        raise SystemExit("已挂钩，先 restore")
    if cur8 != ENTRY_ORIG:
        raise SystemExit("入口字节不符（期望 %s，实际 %s），拒绝安装" % (ENTRY_ORIG.hex(), cur8.hex()))
    c0 = R.read_mem(p, cave, CAVE_MAX)
    if len(c0) != CAVE_MAX or any(c0):
        raise SystemExit("洞穴不是全零(%s...)，拒绝安装" % c0[:16].hex())
    s0 = R.read_mem(p, scr, 4)
    if any(s0):
        raise SystemExit("便签非零(%s)，拒绝安装" % s0.hex())

    stub = bytearray(code)
    for ph, val in ((PH_X, x_const()), (PH_SCR, scr), (PH_RET, vu2 + RESUME)):
        struct.pack_into("<I", stub, stub.find(struct.pack("<I", ph)), val)
    open(RESTORE_FILE, "wb").write(ENTRY_ORIG)
    print("将写入：洞穴 <- 桩 %d B；便签 <- 0；入口 <- 跳板 %s + %#x"
          % (len(stub), THUMB_LDR_PC.hex(), cave | 1))
    if a.dry_run:
        print("[dry-run] 未写入")
        return
    R.write_verify(p, scr, bytes(4))
    R.write_verify(p, cave, bytes(stub))
    R.write_verify(p, entry, THUMB_LDR_PC + struct.pack("<I", cave | 1))
    print("已安装。入口 =", R.read_mem(p, entry, 8).hex())


if __name__ == "__main__":
    main()
