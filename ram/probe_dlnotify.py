"""在水平仪元素构造点请求"数字水平仪"通知流（A-10 的唯一新变量）。

与 probe_subscribe 的差别只有一处：被调函数从
  startOrientationRollNotify  ->  InputService::startDigitalLevelNotify (libObj 0x11C1FC)

用法：python probe_dlnotify.py build|install|status|restore [--dry-run]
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

SITE_VU2 = 0x4FF92C
RESUME_VU2 = 0x4FF934
# B66-勘误：dynsym 值 0x11C1FD（奇）→ Thumb 入口 0x11C1FC，此处原始字节确为
# f0b5 / 83b0 / 00af / 1148 = push {r4,r5,r6,r7,lr} / sub sp,#0xc / add r7,sp,#0 / ldr r0,[pc,#0x44]
DL_START_OBJ = 0x11C1FC
DL_PROLOGUE = bytes.fromhex("f0b5")
CAVE4_OFF = 0x01191D00
ORIG = bytes.fromhex("b0b500af054c0546")
STUB = os.path.join(R.ROOT, "out", "probe_dlnotify.bin")
PH_CALL = 0xDEAD0037
PH_RET = 0xDEAD0038


def check_prologue():
    """B66 守卫：被调函数入口必须是 push 序言，防止跳到指令中间。"""
    d = open(os.path.join(R.ROOT, "fw", "libObj.so"), "rb").read()
    got = d[DL_START_OBJ:DL_START_OBJ + 2]
    if got != DL_PROLOGUE:
        raise SystemExit("入口 %#x 序言为 %s，期望 %s（拒绝调用）"
                         % (DL_START_OBJ, got.hex(), DL_PROLOGUE.hex()))
    print("入口守卫通过：%#x = %s" % (DL_START_OBJ, got.hex()))


def build():
    code = assemble(os.path.join(R.ROOT, "src", "probe_dlnotify.S"), CAVE4_OFF)
    insns, probs = check(code, CAVE4_OFF)
    for ph in (PH_CALL, PH_RET):
        if code.find(struct.pack("<I", ph)) < 0:
            probs.append("占位 %#x 缺失" % ph)
    if code.find(struct.pack("<I", 0x00684906)) < 0:
        probs.append("原字面量 0x00684906 缺失")
    if len(code) > 0x80:
        probs.append("桩超出 0x80")
    if probs:
        raise SystemExit("构建失败: %s" % probs)
    open(STUB, "wb").write(code)
    print("桩 %d B  %s" % (len(code), " ".join(i.mnemonic for i in insns)))
    return code


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["build", "install", "status", "restore"])
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()
    check_prologue()
    code = build()
    if a.cmd == "build":
        return
    p = R.pid()
    obj = G.base_of(p, "libObj.so")
    vu = G.base_of(p, "viewUnified2.so")
    site, cave = vu + SITE_VU2, obj + CAVE4_OFF
    print("pid=%d libObj=%#x vu2=%#x 洞穴4=%#x" % (p, obj, vu, cave))

    if a.cmd == "status":
        cur = R.read_mem(p, site, 8)
        print("入口 %s  %s" % (cur.hex(), "已挂钩" if cur != ORIG else "原厂"))
        print("洞穴4 头 8 B: %s" % R.read_mem(p, cave, 8).hex())
        return

    if a.cmd == "restore":
        R.write_verify(p, site, ORIG)
        R.write_verify(p, cave, bytes(len(code)))
        print("已摘下。入口 =", R.read_mem(p, site, 8).hex())
        return

    cur = R.read_mem(p, site, 8)
    if cur != ORIG:
        raise SystemExit("入口不是原厂 8 字节(%s)，拒绝安装" % cur.hex())
    stub = bytearray(code)
    struct.pack_into("<I", stub, stub.find(struct.pack("<I", PH_CALL)), (obj + DL_START_OBJ) | 1)
    struct.pack_into("<I", stub, stub.find(struct.pack("<I", PH_RET)), (vu + RESUME_VU2) | 1)
    patch = bytes.fromhex("dff800f0") + struct.pack("<I", cave | 1)
    print("DL start %#x  回跳 %#x  补丁 %s" % ((obj + DL_START_OBJ) | 1, (vu + RESUME_VU2) | 1, patch.hex()))
    if a.dry_run:
        print("[dry-run] 未写入")
        return
    R.write_verify(p, cave, bytes(stub))
    R.write_verify(p, site, patch)
    print("已安装。入口 =", R.read_mem(p, site, 8).hex())


if __name__ == "__main__":
    main()
