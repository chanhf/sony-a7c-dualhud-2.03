"""订阅实验：水平仪元素构造时附带 subscribe(1)。

挂载点 vu2 0x4FF92C（PAS 水平仪元素构造），原头 8 字节 b0b500af054c0546。
桩（洞穴4 0x01191D00）复刻原 8 字节语义 -> subscribe(1) -> 跳回 0x4FF934。
subscribe 为按位 OR，幂等；仅写洞穴与入口，不写额外便签。

用法：python probe_subscribe.py install|status|restore [--dry-run]
"""
import argparse
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ram_dualhud as R
import ground as G

SITE_VU2 = 0x4FF92C
RESUME_VU2 = 0x4FF934
SUBSCRIBE_VU2 = 0x49AD40
CAVE4_OFF = 0x01191D00
ORIG = bytes.fromhex("b0b500af054c0546")
STUB_BIN = os.path.join(R.ROOT, "out", "probe_subscribe.bin")
PH_SUB = 0xDEAD0037
PH_RET = 0xDEAD0038


def ground():
    p = R.pid()
    obj = G.base_of(p, "libObj.so")
    vu = G.base_of(p, "viewUnified2.so")
    if not obj or not vu:
        raise SystemExit("拿不到模块基址")
    return p, obj, vu


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["install", "status", "restore"])
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()
    p, obj, vu = ground()
    print("pid=%d libObj=%#x vu2=%#x" % (p, obj, vu))
    site = vu + SITE_VU2
    cave = obj + CAVE4_OFF

    if a.cmd == "status":
        cur = R.read_mem(p, site, 8)
        print("入口 %s  %s" % (cur.hex(), "已挂钩" if cur != ORIG else "原厂"))
        d = R.read_mem(p, cave, 8)
        print("洞穴4 头 8 B: %s" % d.hex())
        return

    if a.cmd == "restore":
        R.write_verify(p, site, ORIG)
        R.write_verify(p, cave, bytes(0x40))
        print("已摘下。入口 =", R.read_mem(p, site, 8).hex())
        return

    cur = R.read_mem(p, site, 8)
    print("入口现值 %s (原厂应为 %s)" % (cur.hex(), ORIG.hex()))
    if cur != ORIG:
        raise SystemExit("入口不是原厂 8 字节，拒绝安装")
    stub = bytearray(open(STUB_BIN, "rb").read())
    for ph, val in ((PH_SUB, (vu + SUBSCRIBE_VU2) | 1), (PH_RET, (vu + RESUME_VU2) | 1)):
        k = stub.find(struct.pack("<I", ph))
        if k < 0:
            raise SystemExit("占位 %#x 缺失" % ph)
        struct.pack_into("<I", stub, k, val)
    patch = bytes.fromhex("dff800f0") + struct.pack("<I", cave | 1)
    print("洞穴4 %#x  subscribe %#x  回跳 %#x" % (cave, (vu + SUBSCRIBE_VU2) | 1, (vu + RESUME_VU2) | 1))
    print("补丁 8 B: %s" % patch.hex())
    if a.dry_run:
        print("[dry-run] 未写入")
        return
    R.write_verify(p, cave, bytes(stub))
    R.write_verify(p, site, patch)
    print("已安装。回读入口 =", R.read_mem(p, site, 8).hex())


if __name__ == "__main__":
    main()
