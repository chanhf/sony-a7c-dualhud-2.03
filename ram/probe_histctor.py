"""直方图元素构造函数诊断桩：install / status / restore。

挂载点 vu2 0x4FF830（原头 8 字节 b0b500af054c0546），
8 字节绝对跳转到 libObj 洞穴3；桩复刻原 8 字节（pc 相对的 ldr 改绝对装载
同一字面量 0x00684A02），记录调用次数与调用者，然后跳回 0x4FF838 继续原逻辑。

判读：
  在第 3 页（水平仪页）切页后计数增加 -> 直方图元素**有被构造**，门控在渲染/挂载层；
  计数不增加                        -> 门控在"决定是否创建该元素"的上层。
"""
import argparse
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ram_dualhud as R
import ground as G

SITE_VU2 = 0x4FF830
RET_VU2 = 0x4FF838
CAVE3_OFF = 0x01191C00
SCRATCH3_OFF = 0x1468000 + 0x200
ORIG = bytes.fromhex("b0b500af054c0546")
STUB_BIN = os.path.join(R.ROOT, "out", "probe_histctor.bin")
PH_SCRATCH = 0xDEAD0027
PH_RET = 0xDEAD0028


def ground():
    p = R.pid()
    obj = G.base_of(p, "libObj.so")
    vu = G.base_of(p, "viewUnified2.so")
    if not obj or not vu:
        raise SystemExit("拿不到模块基址")
    return p, obj, vu


def do_install(p, obj, vu, dry):
    site = vu + SITE_VU2
    cave = obj + CAVE3_OFF
    scr = obj + SCRATCH3_OFF
    cur = R.read_mem(p, site, 8)
    print("ctor 现值 %s (原厂应为 %s)" % (cur.hex(), ORIG.hex()))
    if cur != ORIG:
        raise SystemExit("入口不是原厂 8 字节，拒绝安装")

    stub = bytearray(open(STUB_BIN, "rb").read())
    for ph, val in ((PH_SCRATCH, scr), (PH_RET, (vu + RET_VU2) | 1)):
        k = stub.find(struct.pack("<I", ph))
        if k < 0:
            raise SystemExit("占位 %#x 缺失" % ph)
        struct.pack_into("<I", stub, k, val)
    patch = bytes.fromhex("dff800f0") + struct.pack("<I", cave | 1)
    print("洞穴3 %#x  便签3 %#x  返回 %#x" % (cave, scr, (vu + RET_VU2) | 1))
    print("补丁 8 B: %s" % patch.hex())
    if dry:
        print("[dry-run] 未写入")
        return
    R.write_verify(p, scr, bytes(0x20))
    R.write_verify(p, cave, bytes(stub))
    R.write_verify(p, site, patch)
    print("已安装。回读入口 =", R.read_mem(p, site, 8).hex())


def do_status(p, obj, vu):
    site = vu + SITE_VU2
    scr = obj + SCRATCH3_OFF
    cur = R.read_mem(p, site, 8)
    print("入口 %s  %s" % (cur.hex(), "已挂钩" if cur != ORIG else "原厂"))
    d = R.read_mem(p, scr, 8)
    if len(d) < 8:
        print("便签读取不足")
        return
    cnt, lr = struct.unpack("<II", d)
    where = "?"
    if vu <= lr < vu + 0xC00000:
        where = "vu2+%#x" % (lr - vu)
    elif obj <= lr < obj + 0x1500000:
        where = "libObj+%#x" % (lr - obj)
    print("直方图元素构造次数 = %d   末次调用者 = %#x (%s)" % (cnt, lr, where))


def do_restore(p, obj, vu):
    R.write_verify(p, vu + SITE_VU2, ORIG)
    R.write_verify(p, obj + CAVE3_OFF, bytes(0x40))
    R.write_verify(p, obj + SCRATCH3_OFF, bytes(0x20))
    print("已摘除。入口 =", R.read_mem(p, vu + SITE_VU2, 8).hex())


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["install", "status", "restore"])
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()
    p, obj, vu = ground()
    print("pid=%d libObj=%#x vu2=%#x" % (p, obj, vu))
    if a.cmd == "install":
        do_install(p, obj, vu, a.dry_run)
    elif a.cmd == "status":
        do_status(p, obj, vu)
    else:
        do_restore(p, obj, vu)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
