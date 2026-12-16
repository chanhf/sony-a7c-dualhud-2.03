"""联机：解析模块写在内存里的载荷记录，定位追加的直方图母版块，可选改它的母版 id。

只读模式（默认）把记录里所有 widget 块列出来；
--set-id 0xD1073927 会把末尾那块克隆母版的 +4 字段改回已知 id（仅改内存，断电即恢复）。

用法：
  python tools\\payload_id.py
  python tools\\payload_id.py --set-id 0xD1073927
"""
import argparse
import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "ram"))
import ram_dualhud as R  # noqa: E402

PAYLOAD_OFF = 0x1468000
PAYLOAD_LEN = 0xB24


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--set-id", type=lambda s: int(s, 0), default=None)
    a = ap.parse_args()

    pid = R.pid()
    lib = R.module_base(pid, "libObj.so")
    addr = lib + PAYLOAD_OFF
    data = R.read_mem(pid, addr, PAYLOAD_LEN)
    print("pid=%d  载荷 0x%08X  读到 %d B" % (pid, addr, len(data)))
    if len(data) != PAYLOAD_LEN:
        raise SystemExit("载荷读不全")

    tag = struct.unpack_from("<I", data, 0)[0]
    rec = data[4:]
    print("tag = 0x%08X" % tag)

    tab_off, w_end, f20, f24 = struct.unpack_from("<4I", rec, 0x18)
    print("记录头: tab_off=0x%X w_end=0x%X  +0x20=0x%X  +0x24=0x%X  记录长=%d"
          % (tab_off, w_end, f20, f24, len(rec)))

    # 表：首字节计数，随后 N 个 u16 偏移（**相对表头 tbl**，不是相对记录开头）
    n = rec[tab_off]
    rel = [struct.unpack_from("<H", rec, tab_off + 1 + 2 * i)[0] for i in range(n)]
    offs = [tab_off + o for o in rel]
    print("widget 数 = %d，表头在记录内 0x%X，块区 0x%X..0x%X"
          % (n, tab_off, offs[0] if offs else 0, w_end))

    rows = []
    for i, o in enumerate(offs):
        nxt = offs[i + 1] if i + 1 < n else w_end
        ln = nxt - o
        h0 = struct.unpack_from("<I", rec, o)[0]
        h4 = struct.unpack_from("<I", rec, o + 4)[0]
        last = struct.unpack_from("<I", rec, o + ln - 4)[0] if ln >= 4 else 0
        rows.append((i, o, ln, h0, h4, last))

    for i, o, ln, h0, h4, last in rows:
        mark = ""
        if ln == 60:
            mark = "  <-- 60B 块"
        print("  w%-2d off=0x%03X len=%-3d +0=0x%08X +4=0x%08X 末字=0x%08X%s"
              % (i, o, ln, h0, h4, last, mark))

    target = [r for r in rows if r[2] == 60 and r[4] in (0xD1153927, 0xD1073927)]
    print("\n候选母版块：%d 个" % len(target))
    for i, o, ln, h0, h4, last in target:
        print("  w%d @记录+0x%X  +4=0x%08X  末字（元素 id）=0x%08X" % (i, o, h4, last))

    if a.set_id is not None:
        if not target:
            raise SystemExit("没找到母版块，不改")
        i, o, ln, h0, h4, last = target[-1]
        abs_addr = addr + 4 + o + 4
        old = h4
        R.write_mem(pid, abs_addr, struct.pack("<I", a.set_id & 0xFFFFFFFF))
        back = struct.unpack("<I", R.read_mem(pid, abs_addr, 4))[0]
        print("\n已写 0x%08X @0x%08X: 0x%08X -> 0x%08X  回读 0x%08X %s"
              % (abs_addr, abs_addr, old, a.set_id, back,
                 "一致" if back == (a.set_id & 0xFFFFFFFF) else "不一致！"))


if __name__ == "__main__":
    main()