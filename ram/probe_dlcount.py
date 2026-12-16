"""计数桩：量 InputService::startDigitalLevelNotify（libObj 0x11C1FC）被调频率。

挂载点 0x11C1FC 原头 8 字节 f0b5 83b0 00af 1148：
  push {r4,r5,r6,r7,lr} / sub sp,#0xc / add r7,sp,#0 / ldr r0,[pc,#0x44]
桩按原样搭帧 + 绝对装载同一字面量 + 计数，再跳回 0x11C204。

用法：python probe_dlcount.py build|install|status|restore|poll [--dry-run]
"""
import argparse
import os
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ram_dualhud as R
import ground as G

sys.path.insert(0, os.path.join(R.ROOT, "tools"))
from asm_check import assemble, check  # noqa: E402

ENTRY_OBJ = 0x11C1FC
RESUME_OBJ = 0x11C204
CAVE_OFF = 0x01191E80
SCR_OFF = 0x1468100          # B65：只用 +0x000..+0x2FF
ORIG = bytes.fromhex("f0b583b000af1148")
STUB = os.path.join(R.ROOT, "out", "probe_dlcount.bin")
PH_CNT = 0xDEAD0041
PH_LIT = 0xDEAD0042
PH_RET = 0xDEAD0043


def literal():
    """原 `ldr r0,[pc,#0x44]` 在 0x11C200：PC=(0x11C200+4)&~3=0x11C204，+0x44=0x11C248。"""
    d = open(os.path.join(R.ROOT, "fw", "libObj.so"), "rb").read()
    if d[ENTRY_OBJ:ENTRY_OBJ + 8] != ORIG:
        raise SystemExit("入口字节不是预期序言，拒绝")
    return struct.unpack_from("<I", d, 0x11C248)[0]


def build():
    code = assemble(os.path.join(R.ROOT, "src", "probe_dlcount.S"), CAVE_OFF)
    insns, probs = check(code, CAVE_OFF)
    for ph in (PH_CNT, PH_LIT, PH_RET):
        if code.find(struct.pack("<I", ph)) < 0:
            probs.append("占位 %#x 缺失" % ph)
    if len(code) > 0x80:
        probs.append("桩超长")
    if probs:
        raise SystemExit("构建失败: %s" % probs)
    print("桩 %d B  %s" % (len(code), " ".join(i.mnemonic for i in insns)))
    open(STUB, "wb").write(code)
    return code


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["build", "install", "status", "restore", "poll"])
    ap.add_argument("--secs", type=int, default=20)
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()
    lit = literal()
    code = build()
    print("原字面量 %#x" % lit)
    if a.cmd == "build":
        return
    p = R.pid()
    obj = G.base_of(p, "libObj.so")
    site, cave, scr = obj + ENTRY_OBJ, obj + CAVE_OFF, obj + SCR_OFF
    print("pid=%d libObj=%#x 入口=%#x 洞穴=%#x 计数=%#x" % (p, obj, site, cave, scr))

    if a.cmd == "status":
        cur = R.read_mem(p, site, 8)
        print("入口 %s  %s" % (cur.hex(), "已挂钩" if cur != ORIG else "原厂"))
        print("计数 = %d" % struct.unpack("<I", R.read_mem(p, scr, 4))[0])
        return

    if a.cmd == "poll":
        t0 = time.time()
        last = None
        while time.time() - t0 < a.secs:
            n = struct.unpack("<I", R.read_mem(p, scr, 4))[0]
            if n != last:
                print("t+%.1fs  %d" % (time.time() - t0, n))
                last = n
            time.sleep(1.0)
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
    for ph, val in ((PH_CNT, scr), (PH_LIT, lit), (PH_RET, (obj + RESUME_OBJ) | 1)):
        struct.pack_into("<I", stub, stub.find(struct.pack("<I", ph)), val)
    patch = bytes.fromhex("dff800f0") + struct.pack("<I", cave | 1)
    print("补丁 8 B: %s  回跳 %#x" % (patch.hex(), (obj + RESUME_OBJ) | 1))
    if a.dry_run:
        print("[dry-run] 未写入")
        return
    R.write_verify(p, scr, bytes(8))
    R.write_verify(p, cave, bytes(stub))
    R.write_verify(p, site, patch)
    print("已安装。入口 =", R.read_mem(p, site, 8).hex())


if __name__ == "__main__":
    main()
