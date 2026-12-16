"""水平仪实例指针捕获 + 对象快照采样。

install : 挂 vu2 0x4FF92C，桩把 self 写入便签、构造计数加一，再跳回 0x4FF934
status  : 报入口/洞穴状态、self 指针、构造次数
dump    : 采样对象头 N 字节（默认 0x60），按 4 字节一行打印
restore : 入口写回原厂 8 字节 + 清洞穴

用法：
  python probe_lvlobj.py install|status|restore
  python probe_lvlobj.py dump [--len 0x60]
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
CAVE4_OFF = 0x01191D00
SCR_OFF = 0x1468000          # B65：只用 +0x000..+0x2FF
ORIG = bytes.fromhex("b0b500af054c0546")
STUB_BIN = os.path.join(R.ROOT, "out", "probe_lvlobj.bin")
PH_SCR = 0xDEAD003B
PH_RET = 0xDEAD0038


def ground():
    p = R.pid()
    obj = G.base_of(p, "libObj.so")
    vu = G.base_of(p, "viewUnified2.so")
    if not obj or not vu:
        raise SystemExit("拿不到模块基址")
    return p, obj, vu


def read_self(p, scr):
    selfp, cnt = struct.unpack("<II", R.read_mem(p, scr, 8))
    return selfp, cnt


def cmd_dump(p, scr, n):
    selfp, cnt = read_self(p, scr)
    print("self=%#x  构造次数=%d" % (selfp, cnt))
    if not selfp:
        print("尚未捕获（本页没有水平仪元素被构造）")
        return
    b = R.read_mem(p, selfp, n)
    for i in range(0, len(b), 4):
        w = struct.unpack_from("<I", b, i)[0]
        f = struct.unpack_from("<f", b, i)[0]
        print("  +%02x  %08x   %12.4f" % (i, w, f if abs(f) < 1e6 else 0.0))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["install", "status", "restore", "dump"])
    ap.add_argument("--len", type=lambda s: int(s, 0), default=0x60)
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()
    p, obj, vu = ground()
    scr = obj + SCR_OFF
    site = vu + SITE_VU2
    cave = obj + CAVE4_OFF
    print("pid=%d libObj=%#x vu2=%#x 便签=%#x 洞穴4=%#x" % (p, obj, vu, scr, cave))

    if a.cmd == "status":
        cur = R.read_mem(p, site, 8)
        print("入口 %s  %s" % (cur.hex(), "已挂钩" if cur != ORIG else "原厂"))
        selfp, cnt = read_self(p, scr)
        print("self=%#x 构造次数=%d" % (selfp, cnt))
        return

    if a.cmd == "dump":
        cmd_dump(p, scr, a.len)
        return

    if a.cmd == "restore":
        R.write_verify(p, site, ORIG)
        R.write_verify(p, cave, bytes(0x40))
        print("已摘下。入口 =", R.read_mem(p, site, 8).hex())
        return

    cur = R.read_mem(p, site, 8)
    if cur != ORIG:
        raise SystemExit("入口不是原厂 8 字节(%s)，拒绝安装" % cur.hex())
    stub = bytearray(open(STUB_BIN, "rb").read())
    for ph, val in ((PH_SCR, scr), (PH_RET, (vu + RESUME_VU2) | 1)):
        k = stub.find(struct.pack("<I", ph))
        if k < 0:
            raise SystemExit("占位 %#x 缺失" % ph)
        struct.pack_into("<I", stub, k, val)
    patch = bytes.fromhex("dff800f0") + struct.pack("<I", cave | 1)
    print("桩 %d B  回跳 %#x  补丁 %s" % (len(stub), (vu + RESUME_VU2) | 1, patch.hex()))
    if a.dry_run:
        print("[dry-run] 未写入")
        return
    R.write_verify(p, scr, bytes(8))
    R.write_verify(p, cave, bytes(stub))
    R.write_verify(p, site, patch)
    print("已安装。入口 =", R.read_mem(p, site, 8).hex())


if __name__ == "__main__":
    main()
