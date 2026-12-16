# -*- coding: utf-8 -*-
"""build_s29.py - 生成页 3（槽 0x29）的注入载荷与配套桩。

页 3 记录：uxc 0x2E0C..0x38F4（2792 B），首 4 字节是记录 tag 0x7E008029。
母版 A 0xD1073927 的元素 id 在 0x301B（原 0x94C9CEA8 = 水平仪主体）。

产物：
  out\s29_orig.bin     原样切片（2792 B）
  out\s29_hist.bin     仅把 0x301B 改成 0x70B9EA19（直方图），其余逐字节不变
  out\probe_swap29.bin 桩：比较常量 0x0200802A -> 0x02008029，其余同 probe_swap2a.bin
"""
import struct
ROOT = r"D:\fw203\level_histo\a7c-dualhud"
UXC = ROOT + r"\fw\viewStlrec.uxc"
START, END = 0x2E0C, 0x38F4
ELEM_AT = 0x301B
ELEM_OLD = bytes.fromhex("a8cec994")   # 0x94C9CEA8  水平仪主体
ELEM_NEW = bytes.fromhex("19eab970")   # 0x70B9EA19  直方图

def main():
    uxc = open(UXC, "rb").read()
    seg = uxc[START:END]
    assert len(seg) == END - START == 0xAE8, len(seg)
    tag = struct.unpack_from("<I", seg, 0)[0]
    assert tag == 0x7E008029, hex(tag)
    off = ELEM_AT - START
    assert seg[off:off+4] == ELEM_OLD, seg[off:off+4].hex()
    open(ROOT + r"\out\s29_orig.bin", "wb").write(seg)
    hist = bytearray(seg); hist[off:off+4] = ELEM_NEW
    open(ROOT + r"\out\s29_hist.bin", "wb").write(bytes(hist))

    # 桩：把比较常量换成 0x02008029
    p = bytearray(open(ROOT + r"\out\probe_swap2a.bin", "rb").read())
    i = p.find(struct.pack("<I", 0x0200802A))
    assert i >= 0, "桩里找不到 0x0200802A"
    p[i:i+4] = struct.pack("<I", 0x02008029)
    open(ROOT + r"\out\probe_swap29.bin", "wb").write(bytes(p))

    # 自检
    o = open(ROOT + r"\out\s29_orig.bin", "rb").read()
    h = open(ROOT + r"\out\s29_hist.bin", "rb").read()
    q = open(ROOT + r"\out\probe_swap29.bin", "rb").read()
    print("s29_orig.bin      %4d B  tag=%#010x" % (len(o), struct.unpack_from("<I", o, 0)[0]))
    print("s29_hist.bin      %4d B  tag=%#010x" % (len(h), struct.unpack_from("<I", h, 0)[0]))
    d = [i for i in range(len(o)) if o[i] != h[i]]
    print("两者差异            %d 字节 @ %s" % (len(d), " ".join("%#x" % (START+i) for i in d)))
    print("改后元素 id        %#010x" % struct.unpack_from("<I", h, off)[0])
    print("probe_swap29.bin  %4d B  比较常量=%#010x  便签标记=%s 缓冲标记=%s" % (
        len(q), struct.unpack_from("<I", q, 34)[0],
        "有" if struct.pack("<I",0xDEAD0007) in q else "无",
        "有" if struct.pack("<I",0xDEAD000B) in q else "无"))
    assert len(o) == len(h) == 2792
    assert len(d) == 4

main()

