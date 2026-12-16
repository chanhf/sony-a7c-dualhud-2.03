"""联机：读诊断模块的日志区（libObj+0x1480000），只读。

兼容两代模块：
  DIAG.mod  (magic 'DIAG') → 钩子 1=updateSprite 2=setLevel
  DIAG2.mod (magic 'DAG2') → 钩子 1=updateSprite 2=getLevel 3=openLevelBar

用法：
  python tools\\diag_read.py [--last N] [--reset]
"""
import argparse
import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "ram"))

LOG = 0x1480000
WIDTH = 256
MAGICS = {0x47414944: "DIAG", 0x32474144: "DAG2", 0x33474144: "DAG3", 0x34474144: "DAG4", 0x35474144: "DAG5", 0x36474144: "DAG6", 0x37474144: "DAG7", 0x38474144: "DAG8", 0x39474144: "DAG9", 0x30474144: "DAG10", 0x31474144: "DAG11", 0x3231574D: "DAG12", 0x58333144: "DAG13"}
NAMES = {
    "DIAG": {1: "updateSprite", 2: "setLevel"},
    "DAG2": {1: "updateSprite", 2: "getLevel", 3: "openLevelBar"},
    "DAG3": {1: "lvlbarC1", 2: "histogramC1", 3: "openLevelBar"},
    "DAG4": {1: "setLevel", 2: "moveHlt", 3: "WL_cast", 4: "ILB_cast", 5: "WL_startBlink"},
    "DAG5": {1: "WL_cast", 2: "WL_setAngle", 3: "histogramC1"},
    "DAG6": {1: "WL_cast", 2: "WL_setAngle", 3: "histogramC1"},
    "DAG7": {1: "WL_cast", 2: "WL_setAngle", 3: "feeder280F", 4: "wrap244C74"},
    "DAG8": {1: "WL_cast", 2: "WL_setAngle", 3: "feeder280F", 4: "wrap244C74", 5: "WL_dtor"},
    "DAG9": {1: "WL_cast", 2: "WL_setAngle", 3: "feeder280F", 4: "wrap244C74", 5: "WL_dtor", 6: "WL_dtor_full"},
    "DAG10": {1: "WL_cast", 2: "WL_setAngle", 3: "feeder280F", 4: "wrap244C74", 5: "WL_dtor", 6: "WL_dtor_full"},
    "DAG11": {1: "WL_cast", 2: "WL_setAngle", 3: "feeder280F", 4: "wrap244C74", 5: "WL_dtor", 6: "WL_dtor_full", 7: "MW_del"},
    "DAG12": {1: "WL_cast", 2: "WL_setAngle", 3: "feeder280F", 4: "wrap244C74", 5: "WL_dtor", 6: "WL_dtor_full", 7: "MW_del", 8: "MW_dtor"},
    "DAG13": {1: "WL_setAngle", 2: "WL_dtor_full", 3: "MW_dtor", 4: "BuildReq", 5: "BuildRes"},
}


def fmt_arg(tag, fid, arg):
    if fid == 1:
        return "float=%r" % struct.unpack("<f", struct.pack("<I", arg))[0]
    if fid == 2:
        return "level=%d" % struct.unpack("<h", struct.pack("<H", arg & 0xFFFF))[0]
    if tag in ("DAG3", "DAG4"):
        return "arg1=0x%X" % arg
    return "arg=%d" % (arg & 0xFF)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--last", type=int, default=0)
    ap.add_argument("--reset", action="store_true")
    ap.add_argument("--gen", default=None, help="强制按 DIAG / DAG2 解释（magic 被清零时用）")
    a = ap.parse_args()

    import ram_dualhud as R
    pid = R.pid()
    lib = R.module_base(pid, "libObj.so")
    if not lib:
        raise SystemExit("libObj 基址拿不到")
    hdr = R.read_mem(pid, lib + LOG, 0x40)
    magic = struct.unpack_from("<I", hdr, 0x30)[0]
    gen = MAGICS.get(magic)
    if not gen and a.gen:
        gen = a.gen
        print("libObj=0x%08X 日志区=0x%08X 模块=%s（按 --gen 强制，magic=0x%08X）"
              % (lib, lib + LOG, gen, magic))
    else:
        print("libObj=0x%08X 日志区=0x%08X 模块=%s" % (lib, lib + LOG, gen or "未知(0x%08X)" % magic))
    if not gen:
        print("  [!] magic 不对：模块没 on() 过，或日志区被覆盖")
        return

    idx, total = struct.unpack_from("<2I", hdr, 0)
    # 头部布局：+0x00 idx / +0x04 total / +0x08 起每 4B 一个钩子计数
    ncnt = len(NAMES[gen])
    counters = struct.unpack_from("<%dI" % ncnt, hdr, 8)
    print("序号=%d 总调用=%d" % (idx, total))
    for i, n in NAMES[gen].items():
        print("  %-13s 调用=%d" % (n, counters[i - 1]))

    n = min(idx, WIDTH)
    ents = []
    if n:
        base = idx - n
        raw = R.read_mem(pid, lib + LOG + 0x40, WIDTH * 16)   # 整环一次读，再按环形取
        for k in range(n):
            ents.append(struct.unpack_from("<4I", raw, ((base + k) % WIDTH) * 16))

    agg = {}
    for fid, this, arg, seq in ents:
        agg[(fid, this)] = agg.get((fid, this), 0) + 1
    print("\n[按控件实例汇总]（缓冲内 %d 条）" % len(ents))
    for (fid, this), c in sorted(agg.items(), key=lambda kv: (-kv[1], kv[0])):
        print("  %-13s this=0x%08X 次数=%d" % (NAMES[gen].get(fid, "?"), this, c))

    if a.last:
        print("\n[最近 %d 条]" % min(a.last, len(ents)))
        for fid, this, arg, seq in ents[-a.last:]:
            if gen == "DAG13":
                if fid == 1:
                    v1 = arg & 0xFFFF
                    v2 = (arg >> 16) & 0xFFFF
                    if v2 >= 0x8000: v2 -= 0x10000
                    print("  %-12s this=0x%08X r1=%d r2=%d lr=0x%08X" % (NAMES[gen][fid], this, v1, v2, seq))
                elif fid == 4:
                    print("  BuildReq     req=0x%08X r5=0x%08X caller=0x%08X" % (this, arg, seq))
                elif fid == 5:
                    print("  BuildRes     found=0x%08X req=0x%08X caller=0x%08X" % (this, arg, seq))
                else:
                    print("  %-12s this=0x%08X lr=0x%08X ret=0x%08X" % (NAMES[gen][fid], this, arg, seq))
                continue
            if gen == "DAG5" and fid == 2:
                v1 = arg - 0x100000000 if arg >= 0x80000000 else arg
                v2 = seq - 0x100000000 if seq >= 0x80000000 else seq
                print("  %-13s this=0x%08X r1=%d (0x%X) r2=%d"
                      % (NAMES[gen].get(fid, "?"), this, v1, arg, v2))
                continue
            if gen in ("DAG7", "DAG8", "DAG9", "DAG10", "DAG11", "DAG12") and fid == 2:
                v1 = arg & 0xFFFF
                v2 = (arg >> 16) & 0xFFFF
                if v2 >= 0x8000: v2 -= 0x10000
                print("  %-13s this=0x%08X r1=%d r2=%d lr=0x%08X"
                      % (NAMES[gen].get(fid, "?"), this, v1, v2, seq))
                continue
            if gen in ("DAG7", "DAG8", "DAG9", "DAG10", "DAG11", "DAG12") and fid == 3:
                print("  %-13s view=0x%08X lr=0x%08X r1=0x%08X"
                      % (NAMES[gen].get(fid, "?"), this, arg, seq))
                continue
            if gen in ("DAG8", "DAG9", "DAG10", "DAG11", "DAG12") and fid == 5:
                print("  %-13s this=0x%08X lr=0x%08X r1=0x%08X"
                      % (NAMES[gen].get(fid, "?"), this, arg, seq))
                continue
            if gen == "DAG9" and fid == 6:
                print("  %-13s this=0x%08X lr=0x%08X r1=0x%08X"
                      % (NAMES[gen].get(fid, "?"), this, arg, seq))
                continue
            if gen == "DAG12" and fid == 8:
                print("  %-13s this=0x%08X lr=0x%08X r1=0x%08X"
                      % (NAMES[gen].get(fid, "?"), this, arg, seq))
                continue
            if gen in ("DAG11", "DAG12") and fid == 7:
                print("  %-13s this=0x%08X lr=0x%08X r1=0x%08X"
                      % (NAMES[gen].get(fid, "?"), this, arg, seq))
                continue
            if gen == "DAG10" and fid == 6:
                print("  %-13s this=0x%08X lr=0x%08X ret=0x%08X"
                      % (NAMES[gen].get(fid, "?"), this, arg, seq))
                continue
            if gen in ("DAG7", "DAG8", "DAG9", "DAG10", "DAG11", "DAG12") and fid == 4:
                v1 = arg - 0x100000000 if arg >= 0x80000000 else arg
                print("  %-13s x=%d y=%d lr=0x%08X"
                      % (NAMES[gen].get(fid, "?"), this if this < 0x80000000 else this - 0x100000000, v1, seq))
                continue
            if gen == "DAG6" and fid == 2:
                v1 = arg & 0xFFFF
                v2 = (arg >> 16) & 0xFFFF
                if v2 >= 0x8000: v2 -= 0x10000
                print("  %-13s this=0x%08X r1=%d r2=%d lr=0x%08X"
                      % (NAMES[gen].get(fid, "?"), this, v1, v2, seq))
                continue
            print("  #%-6d %-13s this=0x%08X %s"
                  % (seq, NAMES[gen].get(fid, "?"), this, fmt_arg(gen, fid, arg)))

    if a.reset:
        # 只清 idx/total/计数，保留 +0x30 的 magic（否则读端认不出模块）
        R.write_mem(pid, lib + LOG, b"\0" * 0x30)
        R.write_mem(pid, lib + LOG + 0x34, b"\0" * 0x0C)
        print("\n[reset] 已清零（magic 保留）")


if __name__ == "__main__":
    main()