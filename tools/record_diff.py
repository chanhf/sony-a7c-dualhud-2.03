"""对比"原记录"与"等长改写记录"，把每一处差异说清楚。

用途：在碰相机之前，先证明补丁只做了我们想做的事——多一个控件、表项 +1、w_end 后移、
总长不变，其余字节逐字节相同。

python tools/record_diff.py --uxc fw\viewStlrec.uxc --slot 0x29 --patched out\record_0x29_inplace.bin
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import uxc  # noqa: E402


def widget_id(w):
    # 控件头是 8 字节：前 4 字节是散列，后 4 字节才是控件 id（小端）
    return "%#010x" % int.from_bytes(w[4:8], "little")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--uxc", required=True)
    ap.add_argument("--slot", type=lambda s: int(s, 0), default=0x29)
    ap.add_argument("--patched", required=True)
    a = ap.parse_args()

    u = uxc.load(a.uxc)
    off, total, rec = uxc.record(u, a.slot)
    new = open(a.patched, "rb").read()

    print("原记录   off=%#x len=%d" % (off, total))
    print("补丁记录 len=%d" % len(new))
    if len(new) != total:
        print("!! 长度不等，原地写会踩坏后面 %+d B" % (len(new) - total))
        return 1

    o, n = uxc.parse_widgets(rec), uxc.parse_widgets(new)
    for k in ("tbl", "w_end"):
        print("  %-6s %#06x -> %#06x" % (k, o[k], n[k]))
    print("  r_len  %d -> %d %s" % (o["r_len"], n["r_len"], "（不变，符合预期）" if o["r_len"] == n["r_len"] else "!! 变了"))
    print("  控件数 %d -> %d" % (o["count"], n["count"]))

    oid = [widget_id(w) for w in o["widgets"]]
    nid = [widget_id(w) for w in n["widgets"]]
    added = [i for i in nid if i not in oid]
    gone = [i for i in oid if i not in nid]
    print("  新增控件 %s" % (added or "无"))
    print("  丢失控件 %s" % (gone or "无"))
    same = sum(1 for x, y in zip(oid, nid) if x == y)
    print("  同位同 id %d / %d" % (same, min(len(oid), len(nid))))
    intact = sum(1 for x, y in zip(o["widgets"], n["widgets"]) if x == y)
    print("  原有控件逐字节不变 %d / %d" % (intact, o["count"]))
    if intact != o["count"]:
        print("  !! 有控件内容被改动，说明不是纯追加")
    # 控件区起点 = tbl+1+cnt*2；表项多了几条，控件区就整体后移几字节
    old_start = o["tbl"] + 1 + o["count"] * 2
    new_start = n["tbl"] + 1 + n["count"] * 2
    print("  控件区起点 %#x -> %#x（整体位移 %+d B）" % (old_start, new_start, new_start - old_start))

    d = [i for i in range(total) if rec[i] != new[i]]
    if d:
        print("  差异区间 %#x..%#x（%d B 不同）" % (d[0], d[-1], len(d)))
    else:
        print("  完全相同")
    tail_o = total - o["w_end"]
    tail_n = total - n["w_end"]
    print("  尾部填充 %d -> %d B（让出 %d B）" % (tail_o, tail_n, tail_o - tail_n))
    ok = len(added) >= 1 and not gone and o["r_len"] == n["r_len"] and tail_n >= 0
    print("\n判定:", "PASS" if ok else "CHECK")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
