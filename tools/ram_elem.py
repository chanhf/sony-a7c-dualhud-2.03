"""在 im.elf 内存里的 viewStlrec.uxc 映射页上原地改 slot 0x2A（第2页）的直方图元素。

只改内存（该映射是 r--p 的私有文件映射，/proc/pid/mem 写只落在本进程的 COW 副本，
不写机身、不改文件，断电恢复）。

slot 0x2A 记录：file off 0x38f8，长 2892；widget #06 (0xD1073927) 的 +56 元素 id 在 rec+0x20F。
  原厂 0x70B9EA19（直方图） → 改成 0x94C9CEA8（水平仪元素）

用法：
  python tools\\ram_elem.py --to 0x94C9CEA8
  python tools\\ram_elem.py --revert
"""
from __future__ import annotations

import argparse
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "ram"))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import ram_dualhud as R  # noqa: E402

REC_OFF = 0x38F8
ELEM_OFF = 0x20F
ORIG = 0x70B9EA19
TARGET_DEFAULT = 0x94C9CEA8


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--to", type=lambda s: int(s, 0), default=TARGET_DEFAULT)
    ap.add_argument("--revert", action="store_true")
    a = ap.parse_args()
    want = ORIG if a.revert else a.to

    pid = R.pid()
    lo = None
    for m in R.maps(pid):
        if "viewStlrec.uxc" in m["path"]:
            lo = m["lo"] - m["off"] if m["off"] else m["lo"]
            print("viewStlrec.uxc 映射 %#010x-%#010x %s off=%#x" % (m["lo"], m["hi"], m["perm"], m["off"]))
            break
    if lo is None:
        raise SystemExit("maps 里没有 viewStlrec.uxc 映射")
    addr = lo + REC_OFF + ELEM_OFF
    cur = R.read_mem(pid, addr, 4)
    print("元素槽 %#010x 当前 %s" % (addr, cur.hex()))
    val = int.from_bytes(cur, "little")
    if val not in (ORIG, a.to):
        raise SystemExit("当前值 %#x 既不是原厂也不是上次改的值，停" % val)
    R.write_mem(pid, addr, want.to_bytes(4, "little"))
    back = R.read_mem(pid, addr, 4)
    print("写 %#010x 回读 %s %s" % (want, back.hex(),
                                  "一致 OK" if back == want.to_bytes(4, "little") else "不一致!!"))
    if back != want.to_bytes(4, "little"):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())