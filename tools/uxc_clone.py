"""在 A7C viewStlrec.uxc 上预演「版式补丁」：把直方图 master 克隆进水平版式。

与上游 A7R3A 的 patch_viewstlrec() 同算法，但参数化：
  --level-slot 0x29  --hist-slot 0x2a
  --src-master 0xd1073927  --new-master 0xd1153927
只读输入；--emit 才写 DHUD bin。

用法：
  python uxc_clone.py --uxc fw/viewStlrec.uxc --show
  python uxc_clone.py --uxc fw/viewStlrec.uxc --emit out/dual_hud_payload.bin
"""
import argparse
import struct

import uxc


def dwords(w, n=6):
    return " ".join(f"{struct.unpack_from('<I', w, 4 * i)[0]:#010x}" if len(w) >= 4 * (i + 1) else "--"
                    for i in range(n))


def show(uxc_bytes, slots):
    for slot in slots:
        off, total, rec = uxc.record(uxc_bytes, slot)
        info = uxc.parse_widgets(rec)
        print(f"slot {slot:#04x}  off={off:#06x} len={total} widgets={info['count']} "
              f"w_end={info['w_end']:#x} r_len={info['r_len']:#x}")
        for i, w in enumerate(info["widgets"]):
            wid = struct.unpack_from("<I", w, 4)[0] if len(w) >= 8 else 0
            print(f"   [{i:2d}] id={wid:#010x} len={len(w):3d}  head: {dwords(w)}")
        print()


def clone(uxc_bytes, level_slot, hist_slot, src_master, new_master, inplace=False):
    """inplace=True：吃掉尾部填充，保证输出与记录等长（RAM 原地改写用）。"""
    off_l, total_l, rec_l = uxc.record(uxc_bytes, level_slot)
    off_h, total_h, rec_h = uxc.record(uxc_bytes, hist_slot)
    hist = uxc.parse_widgets(rec_h)
    cands = [w for w in hist["widgets"] if len(w) == 60 and struct.unpack_from("<I", w, 4)[0] == src_master]
    if len(cands) != 1:
        raise SystemExit(f"histogram master {src_master:#010x} count={len(cands)} (need exactly 1)")
    cloned = bytearray(cands[0])
    struct.pack_into("<I", cloned, 4, new_master)

    tbl = struct.unpack_from("<I", rec_l, 0x18)[0]
    w_end = struct.unpack_from("<I", rec_l, 0x1C)[0]
    r_len = struct.unpack_from("<I", rec_l, 0x20)[0]
    cnt = rec_l[tbl]
    offs = list(struct.unpack_from(f"<{cnt}H", rec_l, tbl + 1))
    starts = [tbl + o for o in offs] + [w_end]
    widgets = [rec_l[starts[i]:starts[i + 1]] for i in range(cnt)]
    tail = rec_l[w_end:r_len]

    if any(struct.unpack_from("<I", w, 4)[0] == new_master for w in widgets if len(w) >= 8):
        raise SystemExit(f"new master {new_master:#010x} already present in level layout")

    widgets.append(bytes(cloned))
    new_cnt = len(widgets)
    pos = 1 + new_cnt * 2
    new_offs, body = [], bytearray()
    for w in widgets:
        new_offs.append(pos)
        body.extend(w)
        pos += len(w)
    new_w_end = tbl + pos
    if inplace:
        # 表项多 1 个 u16、控件体多 60 B，合计由尾部填充让出（new_w_end 已含这两项）
        grow = new_w_end - w_end
        if len(tail) < grow:
            raise SystemExit(f"tail {len(tail)} B 不够让出 {grow} B，无法等长改写")
        new_tail = tail[:len(tail) - grow]
        head = bytearray(rec_l[:tbl])
        struct.pack_into("<III", head, 0x1C, new_w_end, r_len, r_len)
        out = bytes(head) + bytes([new_cnt]) + struct.pack(f"<{new_cnt}H", *new_offs) + bytes(body) + new_tail
        if len(out) != r_len:
            raise SystemExit(f"等长改写长度不符：{len(out)} != {r_len}")
        return out

    new_r_len = new_w_end + len(tail)
    head = bytearray(rec_l[:tbl])
    struct.pack_into("<III", head, 0x1C, new_w_end, new_r_len, new_r_len)
    out = bytes(head) + bytes([new_cnt]) + struct.pack(f"<{new_cnt}H", *new_offs) + bytes(body) + tail
    return out


def fnv1a32(data):
    h = 2166136261
    for b in data:
        h = ((h ^ b) * 16777619) & 0xFFFFFFFF
    return h


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--uxc", required=True)
    ap.add_argument("--level-slot", type=lambda s: int(s, 0), default=0x29)
    ap.add_argument("--hist-slot", type=lambda s: int(s, 0), default=0x2A)
    ap.add_argument("--src-master", type=lambda s: int(s, 0), default=0xD1073927)
    ap.add_argument("--new-master", type=lambda s: int(s, 0), default=0xD1153927)
    ap.add_argument("--show", action="store_true")
    ap.add_argument("--emit", default=None)
    ap.add_argument("--pad-to", type=lambda s: int(s, 0), default=0,
                    help="补零到原记录长度，让运行时只换指针、不动长度字段")
    ap.add_argument("--inplace", action="store_true",
                    help="吃掉尾部填充，输出与记录等长（RAM 原地改写用，无 12 B 头）")
    args = ap.parse_args()

    data = open(args.uxc, "rb").read()
    if args.show:
        show(data, [args.level_slot, args.hist_slot])
    if args.emit:
        out = clone(data, args.level_slot, args.hist_slot, args.src_master, args.new_master,
                    inplace=args.inplace)
        if args.inplace:
            open(args.emit, "wb").write(out)
            print(f"in-place record {len(out)} B -> {args.emit} (fnv={fnv1a32(out):#010x})")
            return
        if args.pad_to:
            if len(out) > args.pad_to:
                raise SystemExit(f"payload {len(out)} > pad target {args.pad_to}")
            out = out + b"\x00" * (args.pad_to - len(out))
        blob = struct.pack("<III", 0x44554844, len(out), fnv1a32(out)) + out
        open(args.emit, "wb").write(blob)
        print(f"payload {len(out)} B -> {args.emit} (+12 B header, fnv={fnv1a32(out):#010x})")


if __name__ == "__main__":
    main()
