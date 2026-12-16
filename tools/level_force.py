"""联机：强制开水平仪通知（startDigitalLevelNotify），让 mode5（页2）也能拿到水平仪数据。

背景（本轮实测）：
  - 页3（mode4）水平仪照常动 ⇒ LCD 上真正生效的是 `0x1B6028` / `0x2016E6` 那条分支，
    不是 `0x1B5FF8` / `0x2016B2`（我们上一轮改错了地方，页2 通知根本没开）。
  - 布局：`cmp r0,#4; bne <跳到关闭分支>; blx start`
  - 只改判定恒等太死（4 和 5 不能同时相等），所以直接把“跳过”的出口堵掉：
    `bne` → `nop`，让它每次都走到 start。

两处（同语义、不同视图类）：
  vu2+0x1B602A  `04d1` (bne) -> `00bf` (nop)
  vu2+0x2016E8  `04d1` (bne) -> `00bf` (nop)

配套：先把上一轮三处 `0528` 还原成 `0428`（level_notify.py --restore），
让页3 的语义完全回到原生，只新增“永远开通知”这一条差异。

用法：
  python tools\\level_force.py            # 只读校验
  python tools\\level_force.py --apply
  python tools\\level_force.py --restore  # 00bf -> 04d1
"""
import argparse
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "ram"))

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB  # noqa: E402

SITES = [0x1B602A, 0x2016E8]
BNE = bytes.fromhex("04d1")
NOP = bytes.fromhex("00bf")
FW = os.path.join(ROOT, "fw", "viewUnified2.so")


def verify_offline():
    d = open(FW, "rb").read()
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    ok = True
    for a in SITES:
        raw = d[a:a + 2]
        txt = " ".join("%s %s" % (i.mnemonic, i.op_str) for i in md.disasm(raw, a))
        good = raw in (BNE, NOP)
        ok &= good
        print("  +0x%06X  %s  %-16s %s" % (a, raw.hex(), txt, "OK" if good else "!!"))
    print("  上一处 cmp 是否已还原：", end="")
    cmps = [d[o:o + 2] for o in (0x1B5FF8, 0x2016B2, 0x27F47A)]
    print(" ".join(c.hex() for c in cmps))
    return ok


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--restore", action="store_true")
    a = ap.parse_args()
    print("[离线校验] bne 出口：")
    verify_offline()

    want = BNE if a.restore else NOP
    src = NOP if a.restore else BNE
    print("[计划] bne(04d1) -> nop(00bf) 的%s" % ("还原" if a.restore else "打补丁"))
    if not a.apply:
        print("[dry-run] 未连相机")
        return

    import ram_dualhud as R
    pid = R.pid()
    base = R.module_base(pid, "viewUnified2.so")
    if not base:
        raise SystemExit("vu2 基址拿不到")
    print("[模块] vu2 base 0x%08X pid %d" % (base, pid))
    for off in SITES:
        addr = base + off
        old = R.read_mem(pid, addr, 2)
        if old == want:
            print("  +0x%06X 已是 %s，跳过" % (off, old.hex()))
            continue
        if old != src:
            print("  +0x%06X 原字节 %s 不是预期 %s，跳过（不动）" % (off, old.hex(), src.hex()))
            continue
        R.write_mem(pid, addr, want)
        back = R.read_mem(pid, addr, 2)
        print("  +0x%06X %s -> %s 回读 %s %s"
              % (off, old.hex(), want.hex(), back.hex(),
                 "一致" if back == want else "不一致！"))


if __name__ == "__main__":
    main()