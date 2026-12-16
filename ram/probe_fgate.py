"""构建 F_start / F_stop 的计数观测桩，并支撑 install/status/restore。

两处都是 4 字节 `bl`（不改函数头），桩只计数 + 尾调原目标，语义等价。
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

SITE_A = 0x8642BE
ORIG_A = bytes.fromhex("36f43ffd")
CAVE_A = 0x01191D80
PH_A_CNT, PH_A_TGT = 0xDEAD003B, 0xDEAD0039
TGT_A = 0x49AD40

SITE_B = 0x8641A6
ORIG_B = bytes.fromhex("36f4e1fd")
CAVE_B = 0x01191E00
PH_B_CNT, PH_B_TGT = 0xDEAD003C, 0xDEAD003A
TGT_B = 0x49AD6C

SCR_OFF = 0x1468000
# B65：+0x300 一写即死，实测可用窗口约 0x300 B，只用 +0x000..+0x2FF
SCR_A = SCR_OFF + 0x100
SCR_B = SCR_OFF + 0x200
SCR_WIPE = 8
SCR_LIMIT = 0x300
assert SCR_A + SCR_WIPE <= SCR_OFF + SCR_LIMIT and SCR_B + SCR_WIPE <= SCR_OFF + SCR_LIMIT


def build():
    out = {}
    for name, src, cave, ph_cnt, ph_tgt, tgt in (
        ("A", "probe_fgate_start.S", CAVE_A, PH_A_CNT, PH_A_TGT, TGT_A),
        ("B", "probe_fgate_stop.S", CAVE_B, PH_B_CNT, PH_B_TGT, TGT_B),
    ):
        p = os.path.join(R.ROOT, "src", src)
        code = assemble(p, cave)
        insns, probs = check(code, cave)
        if code.find(struct.pack("<I", ph_cnt)) < 0:
            probs.append("计数占位缺失")
        if code.find(struct.pack("<I", ph_tgt)) < 0:
            probs.append("目标占位缺失")
        if len(code) > 0x60:
            probs.append("桩超长")
        if probs:
            raise SystemExit("构建失败 %s: %s" % (name, probs))
        print("桩%s %d B  %s" % (name, len(code), " ".join(i.mnemonic for i in insns)))
        out[name] = bytearray(code)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["build", "install", "status", "restore"])
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()
    stubs = build()
    if a.cmd == "build":
        return
    p = R.pid()
    obj = G.base_of(p, "libObj.so")
    vu = G.base_of(p, "viewUnified2.so")
    print("pid=%d libObj=%#x vu2=%#x" % (p, obj, vu))
    site_a, site_b = vu + SITE_A, vu + SITE_B
    cave_a, cave_b = obj + CAVE_A, obj + CAVE_B
    scr_a, scr_b = obj + SCR_A, obj + SCR_B

    if a.cmd == "status":
        print("A 入口 %s %s" % (R.read_mem(p, site_a, 4).hex(),
                                "已挂" if R.read_mem(p, site_a, 4) != ORIG_A else "原厂"))
        print("B 入口 %s %s" % (R.read_mem(p, site_b, 4).hex(),
                                "已挂" if R.read_mem(p, site_b, 4) != ORIG_B else "原厂"))
        print("计数 start=%d stop=%d" % (
            struct.unpack("<I", R.read_mem(p, scr_a, 4))[0],
            struct.unpack("<I", R.read_mem(p, scr_b, 4))[0]))
        return

    if a.cmd == "restore":
        R.write_verify(p, site_a, ORIG_A)
        R.write_verify(p, site_b, ORIG_B)
        R.write_verify(p, cave_a, bytes(len(stubs["A"])))
        R.write_verify(p, cave_b, bytes(len(stubs["B"])))
        print("已摘下 A=%s B=%s" % (R.read_mem(p, site_a, 4).hex(), R.read_mem(p, site_b, 4).hex()))
        return

    for tag, site, orig, cave, stub, ph_cnt, scr, ph_tgt, tgt in (
        ("A", site_a, ORIG_A, cave_a, stubs["A"], PH_A_CNT, scr_a, PH_A_TGT, TGT_A),
        ("B", site_b, ORIG_B, cave_b, stubs["B"], PH_B_CNT, scr_b, PH_B_TGT, TGT_B),
    ):
        cur = R.read_mem(p, site, 4)
        if cur != orig:
            raise SystemExit("桩%s 入口不是原厂 4 字节(%s)，拒绝安装" % (tag, cur.hex()))
        k = stub.find(struct.pack("<I", ph_cnt))
        struct.pack_into("<I", stub, k, scr)
        k = stub.find(struct.pack("<I", ph_tgt))
        struct.pack_into("<I", stub, k, (vu + tgt) | 1)
        print("桩%s 洞穴 %#x 计数 %#x 目标 %#x" % (tag, cave, scr, (vu + tgt) | 1))
    patch_a = bytes.fromhex("dff800f0") + struct.pack("<I", cave_a | 1)
    patch_b = bytes.fromhex("dff800f0") + struct.pack("<I", cave_b | 1)
    if a.dry_run:
        print("[dry-run] 未写入")
        return
    R.write_verify(p, scr_a, bytes(SCR_WIPE))
    R.write_verify(p, scr_b, bytes(SCR_WIPE))
    R.write_verify(p, cave_a, bytes(stubs["A"]))
    R.write_verify(p, cave_b, bytes(stubs["B"]))
    R.write_verify(p, site_a, patch_a)
    R.write_verify(p, site_b, patch_b)
    print("已安装 A=%s B=%s" % (R.read_mem(p, site_a, 4).hex(), R.read_mem(p, site_b, 4).hex()))


if __name__ == "__main__":
    main()
