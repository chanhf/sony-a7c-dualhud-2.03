"""UserGetLayoutMode 调用观测桩（只改一个 GOT 槽，不改任何 .text 指令）。

挂载点：vu2 的导入槽 0xB867A4（_ZN15ViewBaseProduct17UserGetLayoutModeEi）。
装桩 = 往该 4 字节槽写"本桩地址|1"；摘桩 = 写回装桩前读到的原值。

桩体本身复刻原函数的两条取数指令（this + dev*4 + 0x13c 处取 mode），
并把 (lr, this, dev, mode) 记进 libObj+0x1468100 的 8 条环形缓冲。

用法：python probe_lmode.py build|install|status|dump|restore [--dry-run]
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
GOT_OFF = 0xB867A4          # vu2 导入槽（vaddr，运行时 = vu2_base + 0xB867A4）
CAVE_OFF = 0x01191E00       # libObj .text 零区洞穴（0x80 字节窗口）
SCR_OFF = 0x1468100         # libObj 便签窗口内
PH_SCR = 0xDEAD0051
RING = 8
ENT = 0x10
HDR = 8            # 计数在 +0x00
DATA = 0x10        # 第 i 条数据在 scr + DATA + i*ENT（桩内偏移 +8/+0xc/+0x10/+0x14）
TOTAL = DATA + RING * ENT   # 0x90 = 144 字节
STUB = os.path.join(R.ROOT, "out", "probe_lmode.bin")
CAVE_MAX = 0x80


def _dynsym_offset(path, sym):
    from elftools.elf.elffile import ELFFile
    with open(path, "rb") as f:
        elf = ELFFile(f)
        for sec in (".dynsym", ".symtab"):
            s = elf.get_section_by_name(sec)
            if s is None:
                continue
            for x in s.iter_symbols():
                if x.name == sym and x["st_value"]:
                    # 函数符号 st_value 带 Thumb 位（bit0=1），GOT 槽存的就是这个值，不能清掉
                    return x["st_value"], x["st_size"]
    return None, None


def _resolve_symbol():
    """符号可能定义在 vu2 自身（本地导出）或 libObj（跨模块导入），两处都查。

    返回 (模块名, 基址键, 偏移, 大小)：
      ("vu2",  "vu2",  0x49D96C, 14)
    """
    for mod, key in (("viewUnified2.so", "vu2"), ("libObj.so", "libObj")):
        off, size = _dynsym_offset(os.path.join(R.ROOT, "fw", mod), SYMBOL)
        if off:
            return key, off, size
    return None, None, None


def _vu2_symbols():
    from elftools.elf.elffile import ELFFile
    out = []
    with open(os.path.join(R.ROOT, "fw", "viewUnified2.so"), "rb") as f:
        elf = ELFFile(f)
        s = elf.get_section_by_name(".dynsym")
        for x in s.iter_symbols():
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
    code = assemble(os.path.join(R.ROOT, "src", "probe_lmode.S"), CAVE_OFF)
    insns, probs = check(code, CAVE_OFF)
    if code.find(struct.pack("<I", PH_SCR)) < 0:
        probs.append("占位 %#x 缺失" % PH_SCR)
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
    mod, off, size = _resolve_symbol()
    bases = {"vu2": vu2, "libObj": obj}
    expect = (bases[mod] + off) if mod else None
    print("pid=%d libObj=%#x vu2=%#x" % (p, obj, vu2))
    print("GOT 槽 %#x  洞穴 %#x  便签 %#x" % (slot, cave, scr))
    if expect:
        print("符号在 %s，偏移 %#x（size %d）→ 期望槽值 %#x"
              % ("vu2" if mod == "vu2" else "libObj", off, size or 0, expect))

    cur = R.read_mem(p, slot, 4)
    if len(cur) != 4:
        raise SystemExit("GOT 槽读取失败")
    curv = struct.unpack("<I", cur)[0]
    hooked = (curv == (cave | 1))
    print("GOT 槽现值 %#x  %s" % (curv, "已挂钩" if hooked else "未挂钩"))

    if a.cmd == "status":
        if not hooked:
            return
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
            lr, this, dev, mode = struct.unpack_from("<4I", raw, i * ENT)
            rel = (lr - vu2) if lr > vu2 else lr
            near = _nearest(syms, rel) if lr > vu2 else None
            print("  #%d  lr=%#x (vu2+%#x%s)  this=%#x  dev=%d  mode=%d"
                  % (i, lr, rel, (" %s+%#x" % (near[1].split("::")[-1], rel - near[0])) if near else "",
                     this, dev, mode))
        return

    if a.cmd == "restore":
        if not hooked:
            raise SystemExit("槽未挂钩，无需摘")
        if not expect:
            raise SystemExit("无法解析符号地址，拒绝还原")
        orig = struct.pack("<I", expect)
        if a.dry_run:
            print("[dry-run] 将写回 %#x" % expect)
            return
        R.write_verify(p, slot, orig)
        R.write_verify(p, cave, bytes(len(code)))
        print("已摘下。槽 =", R.read_mem(p, slot, 4).hex())
        return

    # ---- install ----
    if hooked:
        raise SystemExit("已经挂钩，先 restore")
    if not expect:
        raise SystemExit("无法解析符号地址，拒绝安装")
    if curv != expect:
        raise SystemExit("槽值 %#x 与期望 %#x 不符，拒绝安装（基址或重定位异常）" % (curv, expect))
    c0 = R.read_mem(p, cave, CAVE_MAX)
    if len(c0) != CAVE_MAX or any(c0):
        raise SystemExit("洞穴窗口不是全零(%s...)，拒绝安装" % c0[:16].hex())
    s0 = R.read_mem(p, scr, TOTAL)
    if len(s0) != TOTAL or any(s0):
        raise SystemExit("便签不是全零(%s)，拒绝安装" % s0.hex())
    stub = bytearray(code)
    struct.pack_into("<I", stub, stub.find(struct.pack("<I", PH_SCR)), scr)
    print("桩体（占位已替换）: %s" % bytes(stub).hex())
    print("将写入：洞穴 <- 桩；GOT 槽 %#x <- %#x" % (slot, cave | 1))
    if a.dry_run:
        print("[dry-run] 未写入")
        return
    R.write_verify(p, scr, bytes(TOTAL))
    R.write_verify(p, cave, bytes(stub))
    R.write_verify(p, slot, struct.pack("<I", cave | 1))
    print("已安装。槽 =", R.read_mem(p, slot, 4).hex())


if __name__ == "__main__":
    main()
