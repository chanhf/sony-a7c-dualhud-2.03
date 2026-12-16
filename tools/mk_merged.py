"""按上游算法为 A7C 造合并记录：0x29 的全部控件 + 0x2a 独有的两个直方图控件。

输出两版（tag 不同，其余相同）：
  out/merged_tag0.bin     tag = 0x00000000（上游做法：bit31=0 表示数据内联在 +4）
  out/merged_tag29.bin    tag = 0x7E008029（沿用原厂 mmap 记录的 tag）

记录格式（实测）：
  +0x18 tbl / +0x1C w_end / +0x20 r_len / +0x24 r_len(重复)
  rec[tbl] = 控件数 u8，随后 控件数 × u16 偏移（相对 tbl）
  控件体依次排列，尾部 w_end..r_len
"""
import struct

UXC = r"fw\viewStlrec.uxc"
SLOT_LVL, SLOT_HIST = 0x29, 0x2A
# 0x2a 里有、0x29 里没有的两个控件，及其在 0x2a 中的插入位置
INJECT = [(18, 0x51796E00), (30, 0x6F81F01A)]


def rec_of(uxc, slot):
    cnt = uxc[0x0C]
    base = 0x10 + cnt * 2 + 6
    val = struct.unpack_from("<H", uxc, 0x10 + slot * 2)[0]
    off = base + val * 4
    total = struct.unpack_from("<I", uxc, off + 0x20)[0]
    return uxc[off:off + total]


def parse(r):
    tbl = struct.unpack_from("<I", r, 0x18)[0]
    w_end = struct.unpack_from("<I", r, 0x1C)[0]
    r_len = struct.unpack_from("<I", r, 0x20)[0]
    cnt = r[tbl]
    offs = list(struct.unpack_from("<%dH" % cnt, r, tbl + 1))
    starts = [tbl + o for o in offs] + [w_end]
    ws = [r[starts[i]:starts[i + 1]] for i in range(cnt)]
    return r[:tbl], tbl, w_end, r_len, ws, r[w_end:r_len]


def build(tag):
    uxc = open(UXC, "rb").read()
    hdr, tbl, _, _, lvl, tail = parse(rec_of(uxc, SLOT_LVL))
    _, _, _, _, hist, _ = parse(rec_of(uxc, SLOT_HIST))

    by_id = {struct.unpack_from("<I", w, 4)[0]: w for w in hist if len(w) >= 8}
    ws = list(lvl)
    for pos, wid in INJECT:
        if any(len(w) >= 8 and struct.unpack_from("<I", w, 4)[0] == wid for w in ws):
            raise SystemExit("目标记录里已存在 %#010x，算法前提不成立" % wid)
        ws.insert(pos, by_id[wid])

    n = len(ws)
    pos = 1 + n * 2
    offs, body = [], bytearray()
    for w in ws:
        offs.append(pos)
        body.extend(w)
        pos += len(w)

    new_w_end = tbl + pos
    new_r_len = new_w_end + len(tail)
    h = bytearray(hdr)
    struct.pack_into("<I", h, 0x18, tbl)
    struct.pack_into("<III", h, 0x1C, new_w_end, new_r_len, new_r_len)
    rec = bytes(h) + bytes([n]) + struct.pack("<%dH" % n, *offs) + bytes(body) + tail
    return struct.pack("<I", tag) + rec, (n, new_w_end, new_r_len)


def check(blob):
    tag = struct.unpack_from("<I", blob, 0)[0]
    r = blob[4:]
    hdr, tbl, w_end, r_len, ws, tail = parse(r)
    assert r_len == len(r), (r_len, len(r))
    ids = [struct.unpack_from("<I", w, 4)[0] for w in ws]
    assert len(set(ids)) == len(ids), "控件 id 重复"
    return tag, len(r), tbl, w_end, r_len, len(ws), [hex(i) for i in ids]


for name, tag in (("merged_tag0.bin", 0x00000000), ("merged_tag29.bin", 0x7E008029)):
    blob, meta = build(tag)
    open("out\\" + name, "wb").write(blob)
    tag, ln, tbl, w_end, r_len, nw, ids = check(blob)
    print("%-18s %5d B  tag=%#010x  r_len=%d tbl=%#x w_end=%#x 控件=%d 唯一id=%s"
          % (name, len(blob), tag, ln, tbl, w_end, nw, len(set(ids)) == nw))
