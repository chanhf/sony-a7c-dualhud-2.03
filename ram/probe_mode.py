"""LkmDispmode::GetMode 诊断桩：install / status / restore。

设计要点
--------
* GetMode 原函数正好 8 字节：80b5 00af c068 80bd
  （push {r7,lr} / add r7,sp,#0 / ldr r0,[r0,#0xc] / pop {r7,pc}）
* 洞穴 2（0x01191B00）距 GetMode 约 17 MB，超出 b.w 的 ±16 MB，
  故用 8 字节绝对跳转：ldr pc,[pc,#0] + 4 字节目标（bit0=1 Thumb）。
  8 字节刚好填满原函数，不触碰紧邻的 GetOldMode(0x15D3E8)。
* 桩返回**真实模式**，不改变任何行为；只把 {lr, mode} 记进便签 2。
* 便签 2 = SCRATCH_OFF + 0x100，避开桩 1 使用的 +0/+4。

风险与回滚
----------
* 这是代码注入。GetMode 是高频 getter，桩有问题会崩机 -> 拔电池冷启即恢复（全在 RAM）。
* restore 把原 8 字节写回，并清零洞穴 2 与便签 2。
"""
import argparse
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ram_dualhud as R
import ground as G

SITE_OFF = 0x15D3E0
CAVE2_OFF = 0x01191B00
SCRATCH_OFF = 0x1468000
SCRATCH2_DELTA = 0x100
ORIG = bytes.fromhex("80b500afc06880bd")
STUB_BIN = os.path.join(R.ROOT, "out", "probe_getmode.bin")
PLACEHOLDER = 0xDEAD0017


def ground():
    p = R.pid()
    base = G.base_of(p, "libObj.so")
    if not base:
        raise SystemExit("拿不到 libObj 基址")
    return p, base


def do_install(p, base, dry):
    site = base + SITE_OFF
    cave = base + CAVE2_OFF
    scr2 = base + SCRATCH_OFF + SCRATCH2_DELTA

    cur = R.read_mem(p, site, 8)
    print("GetMode 现值 %s (原厂应为 %s)" % (cur.hex(), ORIG.hex()))
    if cur != ORIG:
        raise SystemExit("入口不是原厂 8 字节，拒绝安装（可能已挂钩或被改动）")

    stub = bytearray(open(STUB_BIN, "rb").read())
    k = stub.find(struct.pack("<I", PLACEHOLDER))
    if k < 0:
        raise SystemExit("桩内占位缺失")
    struct.pack_into("<I", stub, k, scr2)
    patch = bytes.fromhex("dff800f0") + struct.pack("<I", cave | 1)

    print("洞穴2 %#x  便签2 %#x  跳转目标 %#x" % (cave, scr2, cave | 1))
    print("补丁 8 B: %s" % patch.hex())
    # 便签 2 先清零，保证计数从 0 开始
    if dry:
        print("[dry-run] 未写入")
        return
    R.write_verify(p, scr2, bytes(0x80))
    R.write_verify(p, cave, bytes(stub))
    R.write_verify(p, site, patch)
    print("已安装。回读入口 =", R.read_mem(p, site, 8).hex())


def do_status(p, base):
    site = base + SITE_OFF
    scr2 = base + SCRATCH_OFF + SCRATCH2_DELTA
    cur = R.read_mem(p, site, 8)
    print("入口 %s  %s" % (cur.hex(), "已挂钩" if cur != ORIG else "原厂"))
    d = R.read_mem(p, scr2, 0x50)
    if len(d) < 0x50:
        print("便签读取不足：%d B" % len(d))
        return
    cnt = struct.unpack_from("<I", d, 0)[0]
    print("GetMode 调用计数 = %d" % cnt)
    vu = G.base_of(p, "viewUnified2.so")
    for i in range(8):
        lr, mode = struct.unpack_from("<II", d, 8 + i * 8)
        if not lr:
            continue
        where = "?"
        if base <= lr < base + 0x1500000:
            where = "libObj+%#x" % (lr - base)
        elif vu and vu <= lr < vu + 0xC00000:
            where = "vu2+%#x" % (lr - vu)
        print("  槽%d  lr=%#010x (%s)  mode=%d" % (i, lr, where, mode))


def do_restore(p, base):
    site = base + SITE_OFF
    cave = base + CAVE2_OFF
    scr2 = base + SCRATCH_OFF + SCRATCH2_DELTA
    R.write_verify(p, site, ORIG)
    R.write_verify(p, cave, bytes(0x40))
    R.write_verify(p, scr2, bytes(0x80))
    print("已摘除。入口 =", R.read_mem(p, site, 8).hex())


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["install", "status", "restore"])
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()
    p, base = ground()
    print("pid=%d libObj=%#x" % (p, base))
    if a.cmd == "install":
        do_install(p, base, a.dry_run)
    elif a.cmd == "status":
        do_status(p, base)
    else:
        do_restore(p, base)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
