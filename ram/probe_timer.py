"""addTimer 观测桩（环形 64 条，含周期），用于定位高频自更新控件。

用法：
  python ram\probe_timer.py build|install|status|dump|restore [--dry-run]
  python ram\probe_timer.py snap <tag> <addr,addr,...>   # 快照这些对象的 0x400 字节
  python ram\probe_timer.py diff <tagA> <tagB>           # 对比两份快照
"""
import argparse
import json
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ram_dualhud as R
import ground as G

sys.path.insert(0, os.path.join(R.ROOT, "tools"))
from asm_check import assemble, check  # noqa: E402

SYMBOL = "_ZN2ux6wgtsys10WidgetBase8addTimerENS0_9TimerTypeEjRKNS_4core2IDE"
GOT_OFF = 0xB85868
CAVE_OFF = 0x01191E00          # libObj 的零窗口
SCR_OFF = 0x146C000            # libObj 便签（64 条）
PH_SCR = 0xDEAD0071
PH_ORIG = 0xDEAD0072
RING = 64
ENT = 0x10
DATA = 0x08
TOTAL = DATA + RING * ENT
CAVE_MAX = 0x80
STUB = os.path.join(R.ROOT, "out", "probe_timer.bin")
SNAPDIR = os.path.join(R.ROOT, "out", "snap")


def _dynsym(path, sym):
    from elftools.elf.elffile import ELFFile
    with open(path, "rb") as f:
        for sec in (".dynsym", ".symtab"):
            s = ELFFile(f).get_section_by_name(sec)
            if s is None:
                continue
            for x in s.iter_symbols():
                if x.name == sym and x["st_value"]:
                    return x["st_value"], x["st_size"]
    return None, None


def build():
    code = assemble(os.path.join(R.ROOT, "src", "probe_timer.S"), CAVE_OFF)
    _i, probs = check(code, CAVE_OFF)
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
    ap.add_argument("cmd", choices=["build", "install", "status", "dump", "restore", "snap", "diff"])
    ap.add_argument("args", nargs="*")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--size", default="0x400")
    a = ap.parse_args()
    code = build()
    if a.cmd == "build":
        return

    p = R.pid()
    obj = G.base_of(p, "libObj.so")
    vu2 = G.base_of(p, "viewUnified2.so")
    slot, cave, scr = vu2 + GOT_OFF, obj + CAVE_OFF, obj + SCR_OFF
    off, size = _dynsym(os.path.join(R.ROOT, "fw", "libObj.so"), SYMBOL)
    expect = (obj + off) if off else None
    print("pid=%d libObj=%#x vu2=%#x" % (p, obj, vu2))
    print("GOT 槽 %#x 洞穴 %#x 便签 %#x 期望槽值 %s" % (slot, cave, scr, hex(expect) if expect else "?"))

    if a.cmd == "snap":
        tag, addrs = a.args[0], [int(x, 16) for x in a.args[1].split(",") if x]
        n = int(a.size, 16)
        os.makedirs(SNAPDIR, exist_ok=True)
        data = {}
        for ad in addrs:
            b = R.read_mem(p, ad, n)
            if len(b) == n:
                data["%x" % ad] = b.hex()
        open(os.path.join(SNAPDIR, tag + ".json"), "w").write(json.dumps(data))
        print("快照 %s：%d 个对象 × %#x 字节" % (tag, len(data), n))
        return

    if a.cmd == "diff":
        ta, tb = a.args[0], a.args[1]
        A = json.load(open(os.path.join(SNAPDIR, ta + ".json")))
        B = json.load(open(os.path.join(SNAPDIR, tb + ".json")))
        for k in A:
            if k not in B:
                continue
            x, y = bytes.fromhex(A[k]), bytes.fromhex(B[k])
            ch = [i for i in range(min(len(x), len(y))) if x[i] != y[i]]
            if ch:
                print("对象 %s 变化 %d 字节：%s" % (k, len(ch), [hex(i) for i in ch[:12]]))
        return

    cur = R.read_mem(p, slot, 4)
    curv = struct.unpack("<I", cur)[0] if len(cur) == 4 else -1
    hooked = (curv == (cave | 1))
    print("GOT 槽现值 %#x  %s" % (curv, "已挂钩" if hooked else "未挂钩"))

    if a.cmd == "status":
        if hooked:
            print("计数 = %d" % struct.unpack("<I", R.read_mem(p, scr, 4))[0])
        return

    if a.cmd == "dump":
        n = struct.unpack("<I", R.read_mem(p, scr, 4))[0]
        print("计数 = %d" % n)
        if not n:
            return
        raw = R.read_mem(p, scr + DATA, RING * ENT)
        for i in range(min(n, RING)):
            lr, this, typ, period = struct.unpack_from("<4I", raw, i * ENT)
            print("  #%02d lr=vu2+%#x this=%#x type=%d period=%d"
                  % (i, (lr - vu2) if lr > vu2 else lr, this, typ, period))
        return

    if a.cmd == "restore":
        if not hooked:
            raise SystemExit("未挂钩")
        val = expect
        if os.path.exists(os.path.join(R.ROOT, "out", "probe_timer.orig")):
            val = struct.unpack("<I", open(os.path.join(R.ROOT, "out", "probe_timer.orig"), "rb").read(4))[0]
        if a.dry_run:
            print("[dry-run] 写回 %#x" % val)
            return
        R.write_verify(p, slot, struct.pack("<I", val))
        R.write_verify(p, cave, bytes(len(code)))
        R.write_verify(p, scr, bytes(TOTAL))
        print("已摘下")
        return

    if hooked:
        raise SystemExit("已挂钩，先 restore")
    if not expect or curv not in (expect, vu2 + 0x180D2C):
        raise SystemExit("槽值 %#x 不可信（期望 %s）" % (curv, hex(expect) if expect else "?"))
    c0 = R.read_mem(p, cave, CAVE_MAX)
    if len(c0) != CAVE_MAX or any(c0):
        raise SystemExit("洞穴非零(%s...)，拒绝" % c0[:16].hex())
    s0 = R.read_mem(p, scr, TOTAL)
    if len(s0) != TOTAL or any(s0):
        raise SystemExit("便签非零，拒绝")
    stub = bytearray(code)
    struct.pack_into("<I", stub, stub.find(struct.pack("<I", PH_SCR)), scr)
    struct.pack_into("<I", stub, stub.find(struct.pack("<I", PH_ORIG)), expect)
    if a.dry_run:
        print("桩体: %s" % bytes(stub).hex())
        print("[dry-run] 未写入（便签需 %d B）" % TOTAL)
        return
    R.write_verify(p, scr, bytes(TOTAL))
    R.write_verify(p, cave, bytes(stub))
    open(os.path.join(R.ROOT, "out", "probe_timer.orig"), "wb").write(struct.pack("<I", curv))
    R.write_verify(p, slot, struct.pack("<I", cave | 1))
    print("已安装")


if __name__ == "__main__":
    main()
