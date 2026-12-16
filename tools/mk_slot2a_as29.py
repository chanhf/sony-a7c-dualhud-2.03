"""造「0x2a 记录体 + 0x29 身份」：0x2a 原样 2892 B（42 控件 + 它自己的 333 B 尾部），
tag 改成 0x7E008029，让 libObj 0x5E979A 之后的 id 门通过。

依据：
  * libObj 0x5E9778：取记录 -> 建句柄 -> 非空校验 -> 取记录自身 id -> cmp 请求 id，不等走 0xa1 失败；
  * 记录尾部实测 = 81 B 头 + 每控件 6 B（0x29: 81+40*6=321；0x2a: 81+42*6=333），
    即尾部是按控件逐个组织的，追加控件不追加尾条目 -> 越界/空指针（B43）。
  * 0x2a 的控件集 = 0x29 的 40 个 + 2 个直方图控件，且它自己的尾部与 42 个控件完全自洽。

所以本文件是唯一尚未试过的组合：内容用 0x2a（自洽），身份用 0x29（过门）。
"""
import struct

UXC = r"fw\viewStlrec.uxc"
OFF_2A = 0x38F8
LEN_2A = 0xB4C
TAG_29 = 0x7E008029
OUT = r"out\slot2a_as29.bin"


def main():
    u = open(UXC, "rb").read()
    rec = u[OFF_2A:OFF_2A + LEN_2A]
    assert len(rec) == LEN_2A

    tbl = struct.unpack_from("<I", rec, 0x18)[0]
    w_end = struct.unpack_from("<I", rec, 0x1C)[0]
    r_len = struct.unpack_from("<I", rec, 0x20)[0]
    n = rec[tbl]
    offs = list(struct.unpack_from("<%dH" % n, rec, tbl + 1))
    starts = [tbl + o for o in offs] + [w_end]
    assert all(starts[i] < starts[i + 1] for i in range(n)), "控件偏移非单调"
    assert starts[0] >= tbl + 1 + n * 2, "控件体与表重叠"
    ids = [struct.unpack_from("<I", rec, s + 4)[0] for s in starts[:n]]
    tail = rec[w_end:r_len]
    assert r_len == len(rec)
    assert len(tail) == 81 + n * 6, ("尾部不是 81+6n", len(tail), n)

    blob = struct.pack("<I", TAG_29) + rec
    open(OUT, "wb").write(blob)
    back = open(OUT, "rb").read()
    assert back == blob

    print("写入 %s  %d B" % (OUT, len(blob)))
    print("tag=%#010x  r_len=%d  tbl=%#x  w_end=%#x  控件=%d  唯一id=%d  尾部=%d B (=81+6*%d)"
          % (TAG_29, r_len, tbl, w_end, n, len(set(ids)), len(tail), n))
    print("与 0x29 的控件差集：")
    u29 = u[0x2E10:0x2E10 + 0xAE1]
    t29 = struct.unpack_from("<I", u29, 0x18)[0]
    n29 = u29[t29]
    o29 = list(struct.unpack_from("<%dH" % n29, u29, t29 + 1))
    s29 = [t29 + o for o in o29] + [struct.unpack_from("<I", u29, 0x1C)[0]]
    ids29 = {struct.unpack_from("<I", u29, s + 4)[0] for s in s29[:n29]}
    ids2a = set(ids)
    print("   2a 独有：%s" % ["%#010x" % i for i in sorted(ids2a - ids29)])
    print("   29 独有：%s" % ["%#010x" % i for i in sorted(ids29 - ids2a)])
    print("头 16 B: %s" % blob[:16].hex())


if __name__ == "__main__":
    main()
