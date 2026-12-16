"""控件 ctor 入口采样桩：直方图 0x4FF830 / 水平仪 0x4FF92C 各一个实例。

只记录调用者 lr，不改行为。便签：+0 count，+4 起 64 项 = lr。
用法：python probe_ctor.py build|install|status|dump|restore --site hist|lvl [--dry-run]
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
from elftools.elf.elffile import ELFFile  # noqa: E402

SITE_ORIG = bytes.fromhex("b0b500af054c0546")
PH_SCR, PH_RET, PH_VAL = 0xDEAD0007, 0xDEAD0008, 0xDEAD0009
JUMP0 = bytes.fromhex("dff800f0")
NMAX = 64
TOTAL = 4 + NMAX * 4
CAVE_MAX = 0x100

SITES = {
    "hist": dict(site=0x4FF830, cave=0x1193900, scr=0x1471000, lit_off=0x4FF84C),
    "lvl":  dict(site=0x4FF92C, cave=0x1193A00, scr=0x1472000, lit_off=0x4FF948),
}


def elf_u32(path, va):
    with open(path, "rb") as f:
        elf = ELFFile(f)
        for seg in elf.iter_segments():
            if seg["p_type"] == "PT_LOAD" and seg["p_vaddr"] <= va < seg["p_vaddr"] + seg["p_filesz"]:
                f.seek(seg["p_offset"] + (va - seg["p_vaddr"]))
                return struct.unpack("<I", f.read(4))[0]
    raise SystemExit("读不到字面量 %#x" % va)


def build(cfg):
    code = assemble(os.path.join(R.ROOT, "src", "probe_ctor.S"), cfg["cave"])
    insns, probs = check(code, cfg["cave"])
    for ph in (PH_SCR, PH_RET, PH_VAL):
        if code.find(struct.pack("<I", ph)) < 0:
            probs.append("占位 %#x 缺失" % ph)
    if len(code) > CAVE_MAX:
        probs.append("桩超长 %d > %d" % (len(code), CAVE_MAX))
    if probs:
        raise SystemExit("构建失败: %s" % probs)
    return code


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["build", "install", "status", "dump", "restore"])
    ap.add_argument("--site", choices=["hist", "lvl"], required=True)
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()
    cfg = SITES[a.site]
    code = build(cfg)
    print("桩 %d B（窗口 %d B）" % (len(code), CAVE_MAX))
    if a.cmd == "build":
        return

    p = R.pid()
    vu2 = G.base_of(p, "viewUnified2.so")
    obj = G.base_of(p, "libObj.so")
    if not vu2 or not obj:
        raise SystemExit("拿不到模块基址")
    site, cave, scr = vu2 + cfg["site"], obj + cfg["cave"], obj + cfg["scr"]
    ret = site + 8
    val = struct.unpack("<I", R.read_mem(p, vu2 + cfg["lit_off"], 4))[0]
    # 注意：原指令 ldr r4,[pc,#0x14] 取的是"已重定位"的值（vu2+偏移），
    # 必须读运行时内存而不是文件字面量，否则 r4 指向无效地址直接崩（B76）。
    print("site=%s pid=%d vu2=%#x 入口 %#x 洞穴 %#x 便签 %#x 字面量 %#x" % (a.site, p, vu2, site, cave, scr, val))

    cur8 = R.read_mem(p, site, 8)
    hooked = cur8[:4] == JUMP0 and struct.unpack("<I", cur8[4:8])[0] == (cave | 1)
    print("入口现值 %s  %s" % (cur8.hex(), "已挂钩" if hooked else ("原厂" if cur8 == SITE_ORIG else "异常")))

    if a.cmd == "status":
        if hooked:
            n = struct.unpack("<I", R.read_mem(p, scr, 4))[0]
            print("已记录调用 = %d / %d" % (n, NMAX))
        return

    if a.cmd == "dump":
        n = min(struct.unpack("<I", R.read_mem(p, scr, 4))[0], NMAX)
        print("计数 = %d" % n)
        raw = R.read_mem(p, scr + 4, n * 4) if n else b""
        for i in range(n):
            lr = struct.unpack_from("<I", raw, i * 4)[0]
            print("  #%d  lr=%#x  vu2%+#x" % (i, lr, (lr & ~1) - vu2))
        return

    if a.cmd == "restore":
        if not hooked:
            raise SystemExit("未挂钩（%s），无需摘" % cur8.hex())
        R.write_verify(p, site, SITE_ORIG)
        R.write_verify(p, cave, bytes(len(code)))
        R.write_verify(p, scr, bytes(TOTAL))
        print("已摘下。入口 =", R.read_mem(p, site, 8).hex())
        return

    if hooked:
        raise SystemExit("已经挂钩，先 restore")
    if cur8 != SITE_ORIG:
        raise SystemExit("入口现值 %s != 原厂 %s" % (cur8.hex(), SITE_ORIG.hex()))
    c0 = R.read_mem(p, cave, CAVE_MAX)
    if len(c0) != CAVE_MAX or any(c0):
        raise SystemExit("洞穴非全零（%s...）" % c0[:16].hex())
    s0 = R.read_mem(p, scr, TOTAL)
    if len(s0) != TOTAL or any(s0):
        raise SystemExit("便签非全零（%s...）" % s0[:16].hex())

    stub = bytearray(code)
    for ph, v in ((PH_SCR, scr), (PH_RET, ret), (PH_VAL, val)):
        i = stub.find(struct.pack("<I", ph))
        struct.pack_into("<I", stub, i, v)
    print("将写入：洞穴 <- 桩；入口 <- 跳板 -> %#x" % (cave | 1))
    if a.dry_run:
        print("[dry-run] 未写入")
        return
    R.write_verify(p, scr, bytes(TOTAL))
    R.write_verify(p, cave, bytes(stub))
    R.write_verify(p, site, JUMP0 + struct.pack("<I", cave | 1))
    print("已安装。入口 =", R.read_mem(p, site, 8).hex())


if __name__ == "__main__":
    main()
