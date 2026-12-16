"""Gate1 校准采样桩：只记 mode==4 的调用点 lr（去重 64 项）。

照上游的上游 M3 (`src_m3_dualhud.c` 第 320-346 行) 的 g_gate1_lr 白名单 + 校准采样做法。

挂载点：vu2 GOT 槽 0xB867A4（_ZN15ViewBaseProduct17UserGetLayoutModeEi 导入槽）。
桩体复刻原函数两条指令，不改任何 .text；装桩 = 往槽写本桩地址|1，摘桩 = 写回原值。
便签 libObj+0x1468000：+0x00 count, +0x04 起 64 项 lr。

用法：python probe_gate_lr.py build|install|status|dump|restore [--dry-run]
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

SYMBOL = "_ZN15ViewBaseProduct17UserGetLayoutModeEi"
GOT_OFF = 0xB867A4
CAVE_OFF = 0x01193600
SCR_OFF = 0x1468000
PH_SCR = 0xDEAD0061
NMAX = 64
TOTAL = 4 + NMAX * 4          # 260
STUB = os.path.join(R.ROOT, "out", "probe_gate_lr.bin")
CAVE_MAX = 0x80


def _sym_off(path, sym):
    from elftools.elf.elffile import ELFFile
    with open(path, "rb") as f:
        elf = ELFFile(f)
        for sec in (".dynsym", ".symtab"):
            s = elf.get_section_by_name(sec)
            if s is None:
                continue
            for x in s.iter_symbols():
                if x.name == sym and x["st_value"]:
                    return x["st_value"]
    return None


def _vu2_symbols():
    from elftools.elf.elffile import ELFFile
    out = []
    with open(os.path.join(R.ROOT, "fw", "viewUnified2.so"), "rb") as f:
        elf = ELFFile(f)
        for x in elf.get_section_by_name(".dynsym").iter_symbols():
            v = x["st_value"] & ~1
            if v and x["st_shndx"] != "SHN_UNDEF":
                out.append((v, x.name))
    out.sort()
    return out


def _nearest(syms, addr):
    lo, hi = 0, len(syms) - 1
    best = None
    while lo <= hi:
        mid = (lo + hi) // 2
        if syms[mid][0] <= addr:
            best = syms[mid]
            lo = mid + 1
        else:
            hi = mid - 1
    return best


def build():
    code = assemble(os.path.join(R.ROOT, "src", "probe_gate_lr.S"), CAVE_OFF)
    insns, probs = check(code, CAVE_OFF)
    if code.find(struct.pack("<I", PH_SCR)) < 0:
        probs.append("占位 %#x 缺失" % PH_SCR)
    if len(code) > CAVE_MAX:
        probs.append("桩超长 %d > %d" % (len(code), CAVE_MAX))
    if probs:
        raise SystemExit("构建失败: %s" % probs)
    open(STUB, "wb").write(code)
    print("桩 %d B（洞穴窗口 %d B，指令 %d 条）" % (len(code), CAVE_MAX, len(insns)))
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
    vu2 = G.base_of(p, "viewUnified2.so")
    if not obj or not vu2:
        raise SystemExit("模块基址读取失败")
    slot, cave, scr = vu2 + GOT_OFF, obj + CAVE_OFF, obj + SCR_OFF
    off = _sym_off(os.path.join(R.ROOT, "fw", "viewUnified2.so"), SYMBOL)
    expect = (vu2 + off) if off else None
    assert off, "符号未找到"
    print("pid=%d libObj=%#x vu2=%#x" % (p, obj, vu2))
    print("GOT 槽 %#x  洞穴 %#x  便签 %#x  期望槽值 %#x" % (slot, cave, scr, expect))

    cur = struct.unpack("<I", R.read_mem(p, slot, 4))[0]
    hooked = (cur == (cave | 1))
    print("槽现值 %#x  %s" % (cur, "已挂钩" if hooked else "未挂钩"))

    if a.cmd == "status":
        if not hooked:
            return
        n = struct.unpack("<I", R.read_mem(p, scr, 4))[0]
        print("已采到不同 lr 数 = %d / %d" % (n, NMAX))
        return

    if a.cmd == "dump":
        n = struct.unpack("<I", R.read_mem(p, scr, 4))[0]
        n = min(n, NMAX)
        print("计数 = %d" % n)
        raw = R.read_mem(p, scr + 4, n * 4) if n else b""
        syms = _vu2_symbols()
        for i in range(n):
            lr = struct.unpack_from("<I", raw, i * 4)[0]
            t = lr & ~1
            rel = t - vu2
            nb = _nearest(syms, rel) if 0 <= rel < 0x1000000 else None
            near = (" %s+%#x" % (nb[1].split("::")[-1][:44], rel - nb[0])) if nb else ""
            print("  #%d  lr=%#x  vu2%+d (%#x)%s" % (i, lr, rel, rel, near))
        return

    if a.cmd == "restore":
        if not hooked:
            raise SystemExit("槽未挂钩，无需摘")
        if a.dry_run:
            print("[dry-run] 将写回 %#x" % expect)
            return
        R.write_verify(p, slot, struct.pack("<I", expect))
        R.write_verify(p, cave, bytes(len(code)))
        R.write_verify(p, scr, bytes(TOTAL))
        print("已摘下。槽 =", R.read_mem(p, slot, 4).hex())
        return

    if hooked:
        raise SystemExit("已经挂钩，先 restore")
    if cur != expect:
        raise SystemExit("槽值 %#x 与期望 %#x 不符，拒绝安装" % (cur, expect))
    c0 = R.read_mem(p, cave, CAVE_MAX)
    if len(c0) != CAVE_MAX or any(c0):
        raise SystemExit("洞穴窗口不是全零(%s...)，拒绝安装" % c0[:16].hex())
    s0 = R.read_mem(p, scr, TOTAL)
    if len(s0) != TOTAL or any(s0):
        raise SystemExit("便签不是全零(%s...)，拒绝安装" % s0[:16].hex())
    stub = bytearray(code)
    struct.pack_into("<I", stub, stub.find(struct.pack("<I", PH_SCR)), scr)
    print("将写入：洞穴 <- 桩（%d B）；便签清零；槽 %#x <- %#x" % (len(stub), slot, cave | 1))
    if a.dry_run:
        print("[dry-run] 未写入")
        return
    R.write_verify(p, scr, bytes(TOTAL))
    R.write_verify(p, cave, bytes(stub))
    R.write_verify(p, slot, struct.pack("<I", cave | 1))
    print("已安装。槽 =", R.read_mem(p, slot, 4).hex())


if __name__ == "__main__":
    main()
