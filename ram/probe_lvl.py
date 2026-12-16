"""GEN_IconLevelBar::setLevel 调用观测桩（记账后转调原函数）。

挂载点：vu2 GOT 槽 0xB846C0（_ZN16GEN_IconLevelBar8setLevelEh，单一 R_ARM_JUMP_SLOT）。
装桩 = 往该槽写"洞穴地址|1"；桩记一笔后 bx 到 libObj 的 setLevel 本体，行为不变。

用法：python probe_lvl.py build|install|status|dump|restore [--dry-run]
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

SYMBOL = os.environ.get("ZV_LVL_SYM", "_ZN16GEN_IconLevelBar8setLevelEh")
GOT_OFF = int(os.environ.get("ZV_LVL_GOT", "0xB846C0"), 16)
CAVE_OFF = 0x01191E00
SCR_OFF = int(os.environ.get("ZV_SCR", "0x1468100"), 16)
PH_SCR = 0xDEAD0071
PH_ORIG = 0xDEAD0072
RING = 8
ENT = 0x10
DATA = 0x08
TOTAL = DATA + RING * ENT
CAVE_MAX = 0x80
STUB = os.path.join(R.ROOT, "out", "probe_lvl.bin")


def _dynsym(path, sym):
    from elftools.elf.elffile import ELFFile
    with open(path, "rb") as f:
        elf = ELFFile(f)
        for sec in (".dynsym", ".symtab"):
            s = elf.get_section_by_name(sec)
            if s is None:
                continue
            for x in s.iter_symbols():
                if x.name == sym and x["st_value"]:
                    return x["st_value"], x["st_size"]
    return None, None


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
    lo, hi, best = 0, len(syms) - 1, None
    while lo <= hi:
        mid = (lo + hi) // 2
        if syms[mid][0] <= addr:
            best, lo = syms[mid], mid + 1
        else:
            hi = mid - 1
    return best


def build():
    code = assemble(os.path.join(R.ROOT, "src", "probe_lvl.S"), CAVE_OFF)
    _insns, probs = check(code, CAVE_OFF)
    for ph in (PH_SCR, PH_ORIG):
        if code.find(struct.pack("<I", ph)) < 0:
            probs.append("占位 %#x 缺失" % ph)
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
    obj = G.base_of(p, "libObj.so")
    vu2 = G.base_of(p, "viewUnified2.so")
    if not obj or not vu2:
        raise SystemExit("模块基址读取失败")
    slot, cave, scr = vu2 + GOT_OFF, obj + CAVE_OFF, obj + SCR_OFF
    off = size = None
    for mod, base in (("libObj.so", obj), ("viewUnified2.so", vu2)):
        o2, s2 = _dynsym(os.path.join(R.ROOT, "fw", mod), SYMBOL)
        if o2:
            off, size, modname, expect_base = o2, s2, mod, base
            break
    expect = (expect_base + off) if off else None
    print("pid=%d libObj=%#x vu2=%#x" % (p, obj, vu2))
    print("GOT 槽 %#x  洞穴 %#x  便签 %#x" % (slot, cave, scr))
    if expect:
        print("原函数 %s+%#x（size %d）→ 期望槽值 %#x" % (modname, off, size or 0, expect))

    cur = R.read_mem(p, slot, 4)
    if len(cur) != 4:
        raise SystemExit("GOT 槽读取失败")
    curv = struct.unpack("<I", cur)[0]
    hooked = (curv == (cave | 1))
    print("GOT 槽现值 %#x  %s" % (curv, "已挂钩" if hooked else "未挂钩"))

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
        syms = _vu2_symbols()
        raw = R.read_mem(p, scr + DATA, RING * ENT)
        for i in range(min(n, RING)):
            lr, this, lvl, _pad = struct.unpack_from("<4I", raw, i * ENT)
            rel = (lr - vu2) if lr > vu2 else lr
            near = _nearest(syms, rel) if lr > vu2 else None
            print("  #%d  lr=%#x (vu2+%#x%s)  this=%#x  level=%d"
                  % (i, lr, rel,
                     (" %s+%#x" % (near[1].split("::")[-1], rel - near[0])) if near else "",
                     this, lvl))
        return

    if a.cmd == "restore":
        if not hooked:
            raise SystemExit("槽未挂钩，无需摘")
        origf = os.path.join(R.ROOT, "out", "probe_lvl.orig")
        if os.path.exists(origf):
            val = struct.unpack("<I", open(origf, "rb").read(4))[0]
        elif expect:
            val = expect
        else:
            raise SystemExit("无原值记录且无法解析符号，拒绝还原")
        if a.dry_run:
            print("[dry-run] 将写回 %#x" % val)
            return
        R.write_verify(p, slot, struct.pack("<I", val))
        R.write_verify(p, cave, bytes(len(code)))
        R.write_verify(p, scr, bytes(TOTAL))
        print("已摘下。槽 = %#x" % val)
        return

    # ---- install ----
    if hooked:
        raise SystemExit("已经挂钩，先 restore")
    if not expect:
        raise SystemExit("无法解析原函数地址，拒绝安装")
    lazy = vu2 + 0x180D2C          # 未解析时槽里是 PLT0
    if curv not in (expect, lazy):
        raise SystemExit("槽值 %#x 既不是解析地址 %#x 也不是 PLT0 %#x，拒绝安装"
                         % (curv, expect, lazy))
    c0 = R.read_mem(p, cave, CAVE_MAX)
    if len(c0) != CAVE_MAX or any(c0):
        raise SystemExit("洞穴窗口不是全零(%s...)，拒绝安装" % c0[:16].hex())
    s0 = R.read_mem(p, scr, TOTAL)
    if len(s0) != TOTAL or any(s0):
        raise SystemExit("便签不是全零，拒绝安装")
    stub = bytearray(code)
    struct.pack_into("<I", stub, stub.find(struct.pack("<I", PH_SCR)), scr)
    struct.pack_into("<I", stub, stub.find(struct.pack("<I", PH_ORIG)), expect)
    print("桩体: %s" % bytes(stub).hex())
    print("将写入：洞穴 <- 桩；GOT 槽 %#x <- %#x" % (slot, cave | 1))
    if a.dry_run:
        print("[dry-run] 未写入")
        return
    R.write_verify(p, scr, bytes(TOTAL))
    R.write_verify(p, cave, bytes(stub))
    open(os.path.join(R.ROOT, "out", "probe_lvl.orig"), "wb").write(struct.pack("<I", curv))
    R.write_verify(p, slot, struct.pack("<I", cave | 1))
    print("已安装（原值 %#x 已存盘）。槽 = %#x" % (curv, cave | 1))


if __name__ == "__main__":
    main()
