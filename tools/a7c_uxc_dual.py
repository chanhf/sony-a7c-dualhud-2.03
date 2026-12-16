#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""A7C (ILCE-7C FW2.03) viewStlrec.uxc 双显载荷离线分析/生成器。

完全照搬上游 1219864497a-tech/A7R3A-expanded-menu 的算法
(tools/gen_dual_hud_payload.py)，只是把指纹换成 A7C 2.03 实测值。

用法:
  python a7c_uxc_dual.py analyze          # 只分析两条记录的结构
  python a7c_uxc_dual.py build            # 生成 out/dual_hud_s29.bin (2852 B)
"""
from __future__ import annotations

import hashlib
import struct
import sys
from pathlib import Path

UXC = Path(r"D:\fw203\level_histo\a7c-dualhud\fw\viewStlrec.uxc")
OUT = Path(r"D:\fw203\level_histo\a7c-dualhud\out\dual_hud_s29.bin")
UXC_MAGIC = b"uxc\x07"
SLOT_LEVEL = 0x29      # 0x02008029 页3 水平仪
SLOT_HIST = 0x2A       # 0x0200802A 页2 直方图
WID_HIST_SRC_MASTER = 0xD1073927
WID_NEW_MASTER = 0xD1153927


def extract(uxc: bytes, slot: int) -> tuple[bytes, int]:
    assert uxc[:4] == UXC_MAGIC, "bad magic"
    cnt = uxc[0x0C]
    dir_end = 0x10 + cnt * 2
    rec_base = dir_end + 6
    val = struct.unpack_from("<H", uxc, 0x10 + slot * 2)[0]
    if val == 0xFFFF:
        raise ValueError(f"slot {slot:#x} empty")
    off = rec_base + val * 4
    total = struct.unpack_from("<I", uxc, off + 0x20)[0]
    return uxc[off:off + total], off


def parse(rec: bytes):
    tbl = struct.unpack_from("<I", rec, 0x18)[0]
    w_end = struct.unpack_from("<I", rec, 0x1C)[0]
    r_len = struct.unpack_from("<I", rec, 0x20)[0]
    cnt = rec[tbl]
    offs = list(struct.unpack_from(f"<{cnt}H", rec, tbl + 1))
    starts = [tbl + o for o in offs] + [w_end]
    widgets = [rec[starts[i]:starts[i + 1]] for i in range(cnt)]
    return tbl, w_end, r_len, cnt, offs, widgets, rec[w_end:r_len]


def main() -> int:
    uxc = UXC.read_bytes()
    print(f"[uxc] {UXC.name} {len(uxc)} B sha256 {hashlib.sha256(uxc).hexdigest()[:16]}")
    print(f"      slot_cnt={uxc[0x0C]} magic={uxc[:4]!r}")
    rec_l, off_l = extract(uxc, SLOT_LEVEL)
    rec_h, off_h = extract(uxc, SLOT_HIST)
    print(f"[slot 0x29] file 0x{off_l:X} len {len(rec_l)}  tag {struct.unpack_from('<I',rec_l,0)[0]:#010x}")
    print(f"[slot 0x2A] file 0x{off_h:X} len {len(rec_h)}  tag {struct.unpack_from('<I',rec_h,0)[0]:#010x}")

    for name, rec in (("0x29", rec_l), ("0x2A", rec_h)):
        try:
            tbl, w_end, r_len, cnt, offs, ws, tail = parse(rec)
        except Exception as e:
            print(f"[{name}] 解析失败: {e}")
            continue
        print(f"\n== {name} == tbl=0x{tbl:X} w_end=0x{w_end:X} r_len=0x{r_len:X} cnt={cnt} tail={len(tail)}")
        assert offs == sorted(offs), "offsets not sorted"
        for i, w in enumerate(ws):
            ids = struct.unpack_from("<I", w, 4)[0] if len(w) >= 8 else 0
            print(f"  w{i:2d} off=0x{offs[i]:04X} len={len(w):3d} +0={struct.unpack_from('<I',w,0)[0]:#010x} +4={ids:#010x} +8={struct.unpack_from('<I',w,8)[0]:#010x} {w[:12].hex()}")

    # 找直方图母版块
    tbl, w_end, r_len, cnt, offs, ws_h, tail = parse(rec_h)
    cand = [w for w in ws_h if len(w) == 60 and struct.unpack_from("<I", w, 4)[0] == WID_HIST_SRC_MASTER]
    print(f"\n[母版] slot 0x2A 中 len=60 且 +4=={WID_HIST_SRC_MASTER:#010x} 的块: {len(cand)} 个")
    for c in cand:
        print("   " + c.hex())

    if len(sys.argv) > 1 and sys.argv[1] == "build":
        if len(cand) != 1:
            print("[停止] 母版块不唯一")
            return 2
        cloned = bytearray(cand[0])
        struct.pack_into("<I", cloned, 4, WID_NEW_MASTER)
        # 用 slot 0x29 的记录做母体
        tbl, w_end, r_len, cnt, offs, ws_l, tail_l = parse(rec_l)
        if any(len(w) >= 8 and struct.unpack_from("<I", w, 4)[0] == WID_NEW_MASTER for w in ws_l):
            print("[停止] 目标 id 已存在")
            return 2
        ws_l = ws_l + [bytes(cloned)]
        hdr = bytearray(rec_l[:tbl])
        cnt_new = len(ws_l)
        pos = 1 + cnt_new * 2
        offs_new = []
        body = bytearray()
        for w in ws_l:
            offs_new.append(pos)
            body.extend(w)
            pos += len(w)
        new_w_end = tbl + pos
        new_r_len = new_w_end + len(tail_l)
        struct.pack_into("<III", hdr, 0x1C, new_w_end, new_r_len, new_r_len)
        out = bytes(hdr) + bytes([cnt_new]) + struct.pack(f"<{cnt_new}H", *offs_new) + bytes(body) + bytes(tail_l)
        OUT.parent.mkdir(parents=True, exist_ok=True)
        OUT.write_bytes(out)
        print(f"\n[生成] {OUT}  {len(out)} B (+{len(out)-len(rec_l)}) cnt {cnt}->{cnt_new} "
              f"w_end 0x{new_w_end:X} r_len 0x{new_r_len:X}")
        print(f"        sha256 {hashlib.sha256(out).hexdigest()}")
        # 自检：重新解析
        tbl2, we2, rl2, c2, o2, ws2, t2 = parse(out)
        print(f"        [自检] 重新解析 OK cnt={c2} w_end=0x{we2:X} r_len=0x{rl2:X} tail={len(t2)}B "
              f"末块 len={len(ws2[-1])} +4={struct.unpack_from('<I',ws2[-1],4)[0]:#010x}")
        print(f"        [自检] 前 31 块与原记录逐字节一致: "
              f"{all(ws2[i]==ws_l[i] for i in range(31))}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())