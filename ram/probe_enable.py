"""PAS_WaterLeveling 激活开关（0x844CA2 内部 0x844CA6）入口观测桩。

装桩 = 把 0x844CA6 的 4 B（add r7,sp,#0 / mov r4,r0）换成 bl 洞穴；
桩记账后原样执行这两条并 bx lr 回 0x844CAA，行为不变。

用法：python probe_enable.py build|install|status|dump|restore [--dry-run]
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
import keystone  # noqa: E402

SITE_OFF = 0x844CA6          # 被替换的 4 B
SITE_ORIG = bytes.fromhex("00af0446")
RET_OFF = 0x844CAA           # 重放后回到这里（= bl 的 lr）
CAVE_OFF = int(os.environ.get("ZV_EN_CAVE", "0x9E40A8"), 16)  # .rodata 12KB 零区（在 R-X 段内）
SCR_OFF = 0x1468100
PH_SCR = 0xDEAD0071
RING = 8
ENT = 0x10
DATA = 0x10
TOTAL = DATA + RING * ENT
CAVE_MAX = 0x80
STUB = os.path.join(R.ROOT, "out", "probe_enable.bin")


def _bl(from_off, to_off):
    ks = keystone.Ks(keystone.KS_ARCH_ARM, keystone.KS_MODE_THUMB)
    enc, _ = ks.asm("bl #%d" % to_off, from_off)
    if not enc or len(enc) != 4:
        raise SystemExit("bl 编码失败")
    return bytes(enc)


def build():
    code = assemble(os.path.join(R.ROOT, "src", "probe_enable.S"), CAVE_OFF)
    _insns, probs = check(code, CAVE_OFF)
    if code.find(struct.pack("<I", PH_SCR)) < 0:
        probs.append("占位 0xDEAD0071 缺失")
    if len(code) > CAVE_MAX:
        probs.append("桩超长 %d > %d" % (len(code), CAVE_MAX))
    if probs:
        raise SystemExit("构建失败: %s" % probs)
    open(STUB, "wb").write(code)
    print("桩 %d B（洞穴窗口 %d B）" % (len(code), CAVE_MAX))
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
    vu2 = G.base_of(p, "viewUnified2.so")
    obj = G.base_of(p, "libObj.so")
    if not vu2 or not obj:
        raise SystemExit("模块基址读取失败")
    site, cave, scr = vu2 + SITE_OFF, vu2 + CAVE_OFF, obj + SCR_OFF
    bl = _bl(SITE_OFF, CAVE_OFF)
    print("pid=%d vu2=%#x libObj=%#x" % (p, vu2, obj))
    print("补丁点 %#x  洞穴 %#x  便签 %#x" % (site, cave, scr))
    print("bl 编码 %s" % bl.hex())

    cur = R.read_mem(p, site, 4)
    if len(cur) != 4:
        raise SystemExit("补丁点读取失败")
    hooked = (cur == bl)
    print("补丁点现值 %s  %s" % (cur.hex(), "已挂钩" if hooked else "未挂钩"))

    if a.cmd == "status":
        if hooked:
            n = struct.unpack("<I", R.read_mem(p, scr, 4))[0]
            print("计数 = %d" % n)
        return

    if a.cmd == "dump":
        n = struct.unpack("<I", R.read_mem(p, scr, 4))[0]
        print("计数 = %d（环形保留最近 %d 条）" % (n, RING))
        if not n:
            return
        raw = R.read_mem(p, scr + DATA, RING * ENT)
        for i in range(min(n, RING)):
            lr, this, en, _pad = struct.unpack_from("<4I", raw, i * ENT)
            rel = (lr - vu2) if lr > vu2 else lr
            print("  #%d  lr=vu2+%#x  this=%#x  enable=%d" % (i, rel, this, en))
        return

    if a.cmd == "restore":
        if not hooked:
            raise SystemExit("未挂钩，无需摘")
        if a.dry_run:
            print("[dry-run] 将写回 %s 并清零洞穴" % SITE_ORIG.hex())
            return
        R.write_verify(p, site, SITE_ORIG)
        R.write_verify(p, cave, bytes(len(code)))
        R.write_verify(p, scr, bytes(TOTAL))
        print("已摘下：补丁点 = %s" % SITE_ORIG.hex())
        return

    # ---- install ----
    if hooked:
        raise SystemExit("已经挂钩，先 restore")
    if cur != SITE_ORIG:
        raise SystemExit("补丁点原值不是 %s（实际 %s），拒绝安装" % (SITE_ORIG.hex(), cur.hex()))
    c0 = R.read_mem(p, cave, CAVE_MAX)
    if len(c0) != CAVE_MAX or any(c0):
        raise SystemExit("洞穴窗口不是全零(%s...)，拒绝安装" % c0[:16].hex())
    s0 = R.read_mem(p, scr, TOTAL)
    if len(s0) != TOTAL or any(s0):
        raise SystemExit("便签不是全零，拒绝安装")
    stub = bytearray(code)
    struct.pack_into("<I", stub, stub.find(struct.pack("<I", PH_SCR)), scr)
    print("桩体: %s" % bytes(stub).hex())
    print("将写入：洞穴 <- 桩；补丁点 %#x <- bl %#x" % (site, cave))
    if a.dry_run:
        print("[dry-run] 未写入")
        return
    R.write_verify(p, scr, bytes(TOTAL))
    R.write_verify(p, cave, bytes(stub))
    R.write_verify(p, site, bl)
    print("已安装")


if __name__ == "__main__":
    main()
