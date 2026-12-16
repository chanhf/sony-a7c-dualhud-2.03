"""数字水平仪 24 字节数据包观测桩。

挂载点 libObj 0x11C20E（mov r5,r0 / cbnz r0 / ldr r4,[r7,#4] / movs r3,#3），
成功后把 [r4, r4+0x18) 抄进便签环形缓冲，再跳 0x11C218。

用法：python probe_dlpacket.py build|install|status|dump|restore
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
import math  # noqa: E402

SITE_OBJ = 0x11C20E
RESUME_OBJ = 0x11C218
FAIL_OBJ = 0x11C238
CAVE_OFF = 0x01191F80
SCR_OFF = 0x1468180
ORIG = bytes.fromhex("054690b97c680323")
STUB = os.path.join(R.ROOT, "out", "probe_dlpacket.bin")
PH_SCR = 0xDEAD0061
PH_FAIL = 0xDEAD0062
PH_RET = 0xDEAD0063
RING = 8
ENT = 0x18


def build():
    code = assemble(os.path.join(R.ROOT, "src", "probe_dlpacket.S"), CAVE_OFF)
    insns, probs = check(code, CAVE_OFF)
    for ph in (PH_SCR, PH_FAIL, PH_RET):
        if code.find(struct.pack("<I", ph)) < 0:
            probs.append("占位 %#x 缺失" % ph)
    if len(code) > 0xE0:
        probs.append("桩超长 %d" % len(code))
    if probs:
        raise SystemExit("构建失败: %s" % probs)
    print("桩 %d B" % len(code))
    open(STUB, "wb").write(code)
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
    site, cave, scr = obj + SITE_OBJ, obj + CAVE_OFF, obj + SCR_OFF
    print("pid=%d libObj=%#x 入口=%#x 洞穴=%#x 便签=%#x" % (p, obj, site, cave, scr))

    if a.cmd == "status":
        cur = R.read_mem(p, site, 8)
        print("入口 %s  %s" % (cur.hex(), "已挂钩" if cur != ORIG else "原厂"))
        print("计数 = %d" % struct.unpack("<I", R.read_mem(p, scr, 4))[0])
        return

    if a.cmd == "dump":
        n = struct.unpack("<I", R.read_mem(p, scr, 4))[0]
        print("计数 = %d（环形保留最近 8 条，按写入顺序读取前 min(n,8) 条）" % n)
        if not n:
            return
        raw = R.read_mem(p, scr + 8, RING * ENT)
        for i in range(min(n, RING)):
            b = raw[i * ENT:(i + 1) * ENT]
            u = struct.unpack("<6I", b)
            f = struct.unpack("<6f", b)
            print("  #%d %s" % (i, " ".join("%08x" % x for x in u)))
            print("      %s" % " ".join("%.4f" % x if abs(x) < 1e6 and (x == 0 or 1e-6 < abs(x)) else "%.4g" % x for x in f))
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
    struct.pack_into("<I", stub, stub.find(struct.pack("<I", PH_SCR)), scr)
    struct.pack_into("<I", stub, stub.find(struct.pack("<I", PH_FAIL)), (obj + FAIL_OBJ) | 1)
    struct.pack_into("<I", stub, stub.find(struct.pack("<I", PH_RET)), (obj + RESUME_OBJ) | 1)
    patch = bytes.fromhex("dff800f0") + struct.pack("<I", cave | 1)
    print("补丁 %s 回跳 %#x 失败口 %#x" % (patch.hex(), (obj + RESUME_OBJ) | 1, (obj + FAIL_OBJ) | 1))
    if a.dry_run:
        print("[dry-run] 未写入")
        return
    R.write_verify(p, scr, bytes(8 + RING * ENT))
    R.write_verify(p, cave, bytes(stub))
    R.write_verify(p, site, patch)
    print("已安装。入口 =", R.read_mem(p, site, 8).hex())


if __name__ == "__main__":
    main()
