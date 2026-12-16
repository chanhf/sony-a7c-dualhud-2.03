"""route 采样桩：libObj getLayoutMasterWidgetID (0x5EECE6) 入口 8B 跳板，只记录 (r1,r2)。

对上上游 M3 的 gate1 校准采样思路：先采样，白名单/判断后回填。
便签 libObj+0x1470000：+0x00 count，+0x04 起 64 项 ×(r1, r2)。

用法：python probe_route.py build|install|status|dump|restore [--dry-run]
"""
import argparse
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ram_dualhud as R  # noqa: E402
import ground as G  # noqa: E402

sys.path.insert(0, os.path.join(R.ROOT, "tools"))
from asm_check import assemble, check  # noqa: E402

SITE_OFF = 0x5EECE6
SITE_ORIG = bytes.fromhex("90b583b002af0c46")
CAVE_OFF = 0x1193500
SCR_OFF = 0x1470000
PH_SCR = 0xDEAD0007
PH_RET = 0xDEAD0008
JUMP0 = bytes.fromhex("dff800f0")
NMAX = 64
TOTAL = 4 + NMAX * 8
STUB = os.path.join(R.ROOT, "out", "probe_route.bin")
ORIG = os.path.join(R.ROOT, "out", "probe_route.orig")
CAVE_MAX = 0x100


def build():
    code = assemble(os.path.join(R.ROOT, "src", "probe_route.S"), CAVE_OFF)
    insns, probs = check(code, CAVE_OFF)
    for ph in (PH_SCR, PH_RET):
        if code.find(struct.pack("<I", ph)) < 0:
            probs.append("占位 %#x 缺失" % ph)
    if len(code) > CAVE_MAX:
        probs.append("桩超长 %d > %d" % (len(code), CAVE_MAX))
    if probs:
        raise SystemExit("构建失败: %s" % probs)
    open(STUB, "wb").write(code)
    print("桩 %d B（窗口 %d B，指令 %d 条），两个占位均找到" % (len(code), CAVE_MAX, len(insns)))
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
        raise SystemExit("拿不到 libObj 基址")
    site, cave, scr = obj + SITE_OFF, obj + CAVE_OFF, obj + SCR_OFF
    ret = obj + SITE_OFF + 8
    print("pid=%d libObj=%#x" % (p, obj))
    print("入口 %#x  洞穴 %#x  便签 %#x  返回 %#x" % (site, cave, scr, ret))

    cur8 = R.read_mem(p, site, 8)
    hooked = cur8[:4] == JUMP0 and struct.unpack("<I", cur8[4:8])[0] == (cave | 1)
    print("入口现值 %s  %s" % (cur8.hex(), "已挂钩" if hooked else ("原厂" if cur8 == SITE_ORIG else "异常")))

    if a.cmd == "status":
        if hooked:
            n = struct.unpack("<I", R.read_mem(p, scr, 4))[0]
            print("已记录调用数 = %d / %d" % (n, NMAX))
        return

    if a.cmd == "dump":
        n = min(struct.unpack("<I", R.read_mem(p, scr, 4))[0], NMAX)
        print("计数 = %d" % n)
        raw = R.read_mem(p, scr + 4, n * 8) if n else b""
        for i in range(n):
            r1, r2 = struct.unpack_from("<II", raw, i * 8)
            print("  #%d  r1=%#010x  r2=%#010x" % (i, r1, r2))
        return

    if a.cmd == "restore":
        if not hooked:
            raise SystemExit("未挂钩（%s），无需摘" % cur8.hex())
        if a.dry_run:
            print("[dry-run] 将写回 %s" % SITE_ORIG.hex())
            return
        R.write_verify(p, site, SITE_ORIG)
        R.write_verify(p, cave, bytes(len(code)))
        R.write_verify(p, scr, bytes(TOTAL))
        print("已摘下。入口 =", R.read_mem(p, site, 8).hex())
        return

    if hooked:
        raise SystemExit("已经挂钩，先 restore")
    if cur8 != SITE_ORIG:
        raise SystemExit("入口现值 %s != 原厂 %s，拒绝安装" % (cur8.hex(), SITE_ORIG.hex()))
    c0 = R.read_mem(p, cave, CAVE_MAX)
    if len(c0) != CAVE_MAX or any(c0):
        raise SystemExit("洞穴窗口非全零（%s...），拒绝安装" % c0[:16].hex())
    s0 = R.read_mem(p, scr, TOTAL)
    if len(s0) != TOTAL or any(s0):
        raise SystemExit("便签非全零（%s...），拒绝安装" % s0[:16].hex())

    stub = bytearray(code)
    i = stub.find(struct.pack("<I", PH_SCR))
    struct.pack_into("<I", stub, i, scr)
    i = stub.find(struct.pack("<I", PH_RET))
    struct.pack_into("<I", stub, i, ret)
    print("将写入：洞穴 <- 桩（%d B）；入口 <- 跳板 -> %#x" % (len(stub), cave | 1))
    if a.dry_run:
        print("[dry-run] 未写入")
        return
    open(ORIG, "wb").write(SITE_ORIG)
    R.write_verify(p, scr, bytes(TOTAL))
    R.write_verify(p, cave, bytes(stub))
    R.write_verify(p, site, JUMP0 + struct.pack("<I", cave | 1))
    print("已安装。入口 =", R.read_mem(p, site, 8).hex())


if __name__ == "__main__":
    main()
