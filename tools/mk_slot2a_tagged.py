"""造「自洽 0x2a 记录」：原厂 0x2a 记录逐字节副本 + 原 tag 0x7E00802A。

用途：判别页面类是按「请求的 id」(0x29) 选，还是按「记录 tag」选。
  只换内容、不改 tag 时，若第 3 页显示出直方图 -> 类随 tag 走
  若空白/崩 -> 类随请求 id 硬选
"""
import struct

UXC = r"fw\viewStlrec.uxc"
OFF_2A = 0x38F8
LEN_2A = 0xB4C                  # r_len=2892（0xAE1 是 0x29 的）
TAG_2A = 0x7E00802A
OUT = r"out\slot2a_tagged.bin"


def parse(r):
    tbl = struct.unpack_from("<I", r, 0x18)[0]
    w_end = struct.unpack_from("<I", r, 0x1C)[0]
    r_len = struct.unpack_from("<I", r, 0x20)[0]
    n = r[tbl]
    offs = list(struct.unpack_from("<%dH" % n, r, tbl + 1))
    starts = [tbl + o for o in offs] + [w_end]
    ids = [struct.unpack_from("<I", r, s + 4)[0] for s in starts[:n]]
    return tbl, w_end, r_len, n, ids, r[w_end:r_len]


u = open(UXC, "rb").read()
tag_orig = struct.unpack_from("<I", u, OFF_2A - 4)[0]
assert tag_orig == TAG_2A, hex(tag_orig)
rec = u[OFF_2A:OFF_2A + LEN_2A]
tbl, w_end, r_len, n, ids, tail = parse(rec)
assert r_len == len(rec), (r_len, len(rec))
assert n == 42, n
assert len(set(ids)) == n, "控件 id 重复"

blob = struct.pack("<I", TAG_2A) + rec
open(OUT, "wb").write(blob)
back = open(OUT, "rb").read()
assert back == blob
print("写入 %s  %d B" % (OUT, len(blob)))
print("tag=%#010x r_len=%d tbl=%#x w_end=%#x 控件=%d 唯一id=%d 尾部=%d B"
      % (TAG_2A, r_len, tbl, w_end, n, len(set(ids)), len(tail)))
print("头 16 B: %s" % blob[:16].hex())
