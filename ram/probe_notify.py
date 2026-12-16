"""Notify 采样桩（B 方向，8B 绝对跳板版）。

入口 0x11C1FC 是函数首（push/sub/add r7/ldr r0 共 8 字节），
用 8 字节绝对跳板 `ldr r3,[pc,#0]; bx r3; <桩地址|1>` 覆盖，
不改 lr —— 这是触摸项目的做法（B79：bl 会改写 lr 导致返回循环）。

桩重放入口前 4 条（push/sub/add r7/ldr r0），其中 ldr r0 的 PC 相对字面
改为绝对 = *(0x11C24A) = 0xB5F02F01（已从固件读出），跳回 0x11C204。

用法：python probe_notify.py build|install|status|dump|restore [--dry-run]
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

SITE_OFF = 0x011C1FC
CAVE_OFF = 0x1454B00          # 桩放 bss 尾部（0x7947B00，实测 0x40 全零）
RESUME_OFF = 0x011C204        # 重放 4 条后跳回
SCR_OFF = 0x1454A00          # 便签（0x7947A00，实测 32B 全零）
VAL = 0xB5F02F01             # *(0x11C24A)：入口 ldr r0 的 PC 相对字面
PH_SCR = 0xDEAD0061
PH_RES = 0xDEAD0062
PH_VAL = 0xDEAD0065
ORIG8 = bytes([0xF0, 0xB5, 0x83, 0xB0, 0x00, 0xAF, 0x11, 0x48])   # push/sub/add r7/ldr r0
JMP_PREFIX = bytes([0x4B, 0x00, 0x18, 0x47])                       # ldr r3,[pc,#0]; bx r3
CAVE_MAX = 0x40
TOTAL = 8
STUB = os.path.join(R.ROOT, "out", "probe_notify.bin")
REPL = os.path.join(R.ROOT, "out", "probe_notify.orig")


def build():
    code = assemble(os.path.join(R.ROOT, "src", "probe_notify.S"), CAVE_OFF)
    insns, probs = check(code, CAVE_OFF)
    probs = [x for x in probs if "decode gap" not in x]
    for ph, what in ((PH_SCR, "便签"), (PH_RES, "跳回"), (PH_VAL, "实参")):
        if code.find(struct.pack("<I", ph)) < 0:
            probs.append("%s占位 %#x 缺失" % (what, ph))
    if len(code) > CAVE_MAX:
        probs.append("桩超长 %d > %d" % (len(code), CAVE_MAX))
    if probs:
        raise SystemExit("构建失败: %s" % probs)
    open(STUB, "wb").write(code)
    print("桩 %d B（窗口 %d B，指令 %d 条）" % (len(code), CAVE_MAX, len(insns)))
    return code


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["build", "install", "status", "dump", "restore"])
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()
    code = build()
    if a.cmd == "build":
        return

    p = R.pid()
    obj = G.base_of(p, "libObj.so")
    if not obj:
        raise SystemExit("libObj 基址读取失败")
    site, cave, scr = obj + SITE_OFF, obj + CAVE_OFF, obj + SCR_OFF
    res = obj + RESUME_OFF
    val = VAL
    print("pid=%d libObj=%#x" % (p, obj))
    print("入口 %#x  洞穴 %#x  便签 %#x  跳回 %#x" % (site, cave, scr, res))

    cur = R.read_mem(p, site, 8)
    orig = None
    if os.path.exists(REPL):
        orig = open(REPL, "rb").read()
        if len(orig) == 8:
            print("原字节（已存）%s" % orig.hex())
    hooked = bool(cur) and cur[0] == 0x4B and cur[1] == 0x00

    if a.cmd == "restore":
        if not hooked:
            raise SystemExit("入口不是我们的跳板（%s），拒绝 restore" % cur.hex())
        if orig is None:
            orig = ORIG8
        R.write_verify(p, site, orig)
        R.write_verify(p, cave, bytes(len(code)))
        R.write_verify(p, scr, bytes(TOTAL))
        print("已摘下。入口 =", R.read_mem(p, site, 8).hex())
        return

    if a.cmd == "status":
        n = struct.unpack("<I", R.read_mem(p, scr, 4))[0]
        print("入口现值 %s  %s" % (cur.hex(), "已挂钩" if hooked else "未挂钩"))
        if hooked:
            print("计数 = %d" % n)
        return

    if a.cmd == "dump":
        n = struct.unpack("<I", R.read_mem(p, scr, 4))[0]
        print("计数 = %d" % n)
        return

    if hooked:
        raise SystemExit("已经挂钩，先 restore")
    if cur != ORIG8:
        raise SystemExit("入口现值 %s 与预期 %s 不符，拒绝安装" % (cur.hex(), ORIG8.hex()))
    c0 = R.read_mem(p, cave, CAVE_MAX)
    if len(c0) != CAVE_MAX or any(c0):
        raise SystemExit("洞穴窗口不是全零(%s...)，拒绝安装" % c0[:16].hex())
    s0 = R.read_mem(p, scr, TOTAL)
    if len(s0) != TOTAL or any(s0):
        raise SystemExit("便签不是全零(%s...)，拒绝安装" % s0[:16].hex())
    stub = bytearray(code)
    stub = stub.replace(struct.pack("<I", PH_SCR), struct.pack("<I", scr))
    stub = stub.replace(struct.pack("<I", PH_RES), struct.pack("<I", res))
    stub = stub.replace(struct.pack("<I", PH_VAL), struct.pack("<I", val))
    patch = JMP_PREFIX + struct.pack("<I", cave | 1)
    print("将写入：入口 %#x <- %s（8B）；洞穴 <- 桩（%d B）；便签清零"
          % (site, patch.hex(), len(stub)))
    if a.dry_run:
        print("[dry-run] 未写入")
        return
    R.write_verify(p, scr, bytes(TOTAL))
    R.write_verify(p, cave, bytes(stub))
    open(REPL, "wb").write(ORIG8)
    R.write_verify(p, site, patch)
    print("已安装。入口 =", R.read_mem(p, site, 8).hex())


if __name__ == "__main__":
    main()
