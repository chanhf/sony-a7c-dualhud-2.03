"""联机：让 mode5（页2，直方图页）也开 startDigitalLevelNotify。

原理：水平仪是"订阅式"数据（libdig_level.so 独立服务），视图里只有一处开关——
  vu2+0x1B5FE2 家族：getLayoutMode()==4 时 blx startDigitalLevelNotify，否则 stop。
  把判定里的 4 改成 5，页2 也开；页3 原样保留 4（另一条），所以页3 不受影响。

三处（同语义、不同视图类），都只改 `cmp r0,#4` 的立即数（0428 -> 0528）：
  0x1B5FF8  LCD 主路径（与我们挂钩的直方图门控同家族）
  0x2016B2  同步 A
  0x27F47A  同步 B

用法：
  python tools\\level_notify.py            # 只读校验（不动内存）
  python tools\\level_notify.py --apply
  python tools\\level_notify.py --restore  # 改回 4
"""
import argparse
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "ram"))
sys.path.insert(0, os.path.join(ROOT, "tools"))

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB  # noqa: E402

SITES = [0x1B5FF8, 0x2016B2, 0x27F47A]
PATCH = {4: bytes.fromhex("0428"), 5: bytes.fromhex("0528")}
FW = os.path.join(ROOT, "fw", "viewUnified2.so")


def check_offline():
    d = open(FW, "rb").read()
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    for a in SITES:
        raw = d[a:a + 2]
        txt = " ".join("%s %s" % (i.mnemonic, i.op_str) for i in md.disasm(raw, a))
        ok = raw in (PATCH[4], PATCH[5]) and "r0, #4" in txt or "r0, #5" in txt
        print("  +0x%06X  %s  %-18s %s" % (a, raw.hex(), txt,
                                           "OK" if raw in PATCH.values() else "!! 不是预期的 cmp"))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--restore", action="store_true")
    a = ap.parse_args()
    want = 4 if a.restore else 5

    print("[离线校验] 三处判定指令：")
    check_offline()
    print("[计划] 把 cmp 的立即数改成 %d（%s）" % (want, PATCH[want].hex()))
    if not a.apply:
        print("[dry-run] 未连相机")
        return

    import ram_dualhud as R
    pid = R.pid()
    base = R.module_base(pid, "viewUnified2.so")
    if not base:
        raise SystemExit("vu2 基址拿不到")
    print("[模块] vu2 base 0x%08X  pid %d" % (base, pid))
    for off in SITES:
        addr = base + off
        old = R.read_mem(pid, addr, 2)
        if old == PATCH[want]:
            print("  +0x%06X 已是 %s，跳过" % (off, old.hex()))
            continue
        if old != PATCH[4 if want == 5 else 5]:
            print("  +0x%06X 原字节 %s 不是预期值，跳过（不动）" % (off, old.hex()))
            continue
        R.write_mem(pid, addr, PATCH[want])
        back = R.read_mem(pid, addr, 2)
        print("  +0x%06X %s -> %s 回读 %s %s"
              % (off, old.hex(), PATCH[want].hex(), back.hex(),
                 "一致" if back == PATCH[want] else "不一致！"))


if __name__ == "__main__":
    main()