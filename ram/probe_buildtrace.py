"""建版式追踪桩：记录每次 build 的 (id, self, lr)，用于对比第 2 / 第 3 页。

挂载点 libObj 0x5E9778，原头 8 字节 2de9f04f 93b006af
（push.w {r4..r11,lr} / sub sp,#0x4c / add r7,sp,#0x18），桩复刻后跳回 0x5E9780。

用法：python probe_buildtrace.py build|install|status|restore|dump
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

SITE_OBJ = 0x5E9778
RESUME_OBJ = 0x5E9780
CAVE_OFF = 0x01191F00
SCR_OFF = 0x1468000
ORIG = bytes.fromhex("2de9f04f93b006af")
STUB = os.path.join(R.ROOT, "out", "probe_buildtrace.bin")
PH_SCR = 0xDEAD0051
PH_RET = 0xDEAD0052
RING = 16


def build():
    code = assemble(os.path.join(R.ROOT, "src", "probe_buildtrace.S"), CAVE_OFF)
    insns, probs = check(code, CAVE_OFF)
    for ph in (PH_SCR, PH_RET):
        if code.find(struct.pack("<I", ph)) < 0:
            probs.append("占位 %#x 缺失" % ph)
    if len(code) > 0xC0:
        probs.append("桩超长 %d" % len(code))
    if probs:
        raise SystemExit("构建失败: %s" % probs)
    print("桩 %d B  %s" % (len(code), " ".join(i.mnemonic for i in insns)))
    open(STUB, "wb").write(code)
    return code


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["build", "install", "status", "restore", "dump"])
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
        print("计数 = %d" % n)
        raw = R.read_mem(p, scr + 8, RING * 16)
        for i in range(min(n, RING)):
            rid, selfp, lr, _ = struct.unpack_from("<IIII", raw, i * 16)
            print("  #%02d id=%#010x self=%#010x lr=%#010x" % (i, rid, selfp, lr))
        if n > RING:
            print("  （环形已覆盖，仅保留最近 %d 条的前 %d 条顺序不可靠）" % (RING, RING))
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
    struct.pack_into("<I", stub, stub.find(struct.pack("<I", PH_RET)), (obj + RESUME_OBJ) | 1)
    patch = bytes.fromhex("dff800f0") + struct.pack("<I", cave | 1)
    print("补丁 %s  回跳 %#x" % (patch.hex(), (obj + RESUME_OBJ) | 1))
    if a.dry_run:
        print("[dry-run] 未写入")
        return
    R.write_verify(p, scr, bytes(8 + RING * 16))
    R.write_verify(p, cave, bytes(stub))
    R.write_verify(p, site, patch)
    print("已安装。入口 =", R.read_mem(p, site, 8).hex())


if __name__ == "__main__":
    main()
