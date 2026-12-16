"""通用 viewStlrec.uxc 解析器（只读）。

格式依据上游 clean-room 生成器 host/gen_dual_hud_payload.py：
  +0x00  magic "uxc\\x07"
  +0x0C  slot 数量 (u8)
  +0x10  slot 目录，slot_cnt 个 u16，值 * 4 相对 rec_base
  rec_base = 0x10 + slot_cnt*2 + 6
  record: +0x18 tbl, +0x1C w_end, +0x20 r_len(u32)
  widget 表: [cnt u8][cnt * u16 相对 tbl 的偏移]，widget 依次排布
"""
import struct
import sys

UXC_MAGIC = b"uxc\x07"


def load(path):
    return open(path, "rb").read()


def header(uxc):
    if uxc[:4] != UXC_MAGIC:
        raise ValueError(f"bad magic {uxc[:4]!r}")
    slot_cnt = uxc[0x0C]
    dir_end = 0x10 + slot_cnt * 2
    rec_base = dir_end + 6
    return slot_cnt, dir_end, rec_base


def record(uxc, slot):
    slot_cnt, dir_end, rec_base = header(uxc)
    val = struct.unpack_from("<H", uxc, 0x10 + slot * 2)[0]
    if val == 0xFFFF:
        return None
    off = rec_base + val * 4
    total = struct.unpack_from("<I", uxc, off + 0x20)[0]
    return off, total, uxc[off:off + total]


def parse_widgets(rec):
    tbl = struct.unpack_from("<I", rec, 0x18)[0]
    w_end = struct.unpack_from("<I", rec, 0x1C)[0]
    r_len = struct.unpack_from("<I", rec, 0x20)[0]
    cnt = rec[tbl]
    offs = list(struct.unpack_from(f"<{cnt}H", rec, tbl + 1))
    starts = [tbl + o for o in offs] + [w_end]
    widgets = [rec[starts[i]:starts[i + 1]] for i in range(cnt)]
    return {"tbl": tbl, "w_end": w_end, "r_len": r_len, "count": cnt, "widgets": widgets}


def dump(path, max_widgets=12):
    uxc = load(path)
    slot_cnt, dir_end, rec_base = header(uxc)
    print(f"file        {path}  ({len(uxc)} B)")
    print(f"slot_cnt    {slot_cnt}  dir_end={dir_end:#x} rec_base={rec_base:#x}")
    for slot in range(slot_cnt):
        try:
            got = record(uxc, slot)
        except Exception as exc:  # noqa: BLE001
            print(f"slot {slot:#04x}  ERR {exc}")
            continue
        if got is None:
            print(f"slot {slot:#04x}  <empty>")
            continue
        off, total, rec = got
        try:
            info = parse_widgets(rec)
        except Exception as exc:  # noqa: BLE001
            print(f"slot {slot:#04x}  off={off:#06x} len={total}  parse-ERR {exc}")
            continue
        ids = []
        for w in info["widgets"]:
            wid = struct.unpack_from("<I", w, 4)[0] if len(w) >= 8 else None
            ids.append(f"{wid:#010x}({len(w)})" if wid is not None else f"?({len(w)})")
        print(f"slot {slot:#04x}  off={off:#06x} len={total:5d} widgets={info['count']:3d} "
              f"tbl={info['tbl']:#x} w_end={info['w_end']:#x} r_len={info['r_len']:#x}")
        if info["count"] <= max_widgets:
            print("           ids: " + " ".join(ids))
        else:
            print("           ids[:8]: " + " ".join(ids[:8]) + " ...")


if __name__ == "__main__":
    for p in sys.argv[1:]:
        dump(p)
