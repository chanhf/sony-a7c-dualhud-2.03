"""联机：把载荷换成"页2 记录 + 追加水平仪块"，并让 H0 改成拦截 slot 0x2A。

为什么这么做：页2 的直方图是原生元素，数据源齐全（会动）；水平仪只要 notify 开着就能动。
在页2 的记录里再追加一块"水平仪元素"的母版块，即可同屏。

只改内存：
  - 新载荷写到 libObj 的 bss 空区（0x1470000）；
  - 改模块池字：res_id 过滤器 0x02008029 -> 0x0200802A，载荷指针 -> 新地址；
  - 保留 arm 开关。
断电即全部恢复。

用法：python tools\\serve_p2.py [--resid 0x0200802A] [--at 0x1470000]
"""
import argparse
import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "ram"))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import ram_dualhud as R  # noqa: E402
import a7c_uxc_dual as U  # noqa: E402

SCRATCH_OFF = 0x1468C00
POOL_RESID = 0x208      # 模块 code 里的 res_id 常量槽（不参与重定位）
POOL_PAYLOAD = 0x20C    # 模块 code 里的载荷指针槽（参与重定位）
TAG = 0x7E008000


def build_dual_page2():
    """页2 记录 + 追加页3 的水平仪块。返回 (payload, info)。"""
    uxc = U.UXC.read_bytes()
    rec_h, _ = U.extract(uxc, U.SLOT_HIST)       # 0x2A 直方图页（母体）
    rec_l, _ = U.extract(uxc, U.SLOT_LEVEL)      # 0x29 水平仪页（取水平仪块）

    tbl, w_end, r_len, cnt, offs, ws_h, tail = U.parse(rec_h)
    _t2, _w2, _r2, _c2, _o2, ws_l, _t = U.parse(rec_l)

    # 页3 里画水平仪的那块：60 B、母版 0xD1073927、元素 0x94C9CEA8
    level_block = None
    for w in ws_l:
        if len(w) == 60 and struct.unpack_from("<I", w, 4)[0] == 0xD1073927 \
                and struct.unpack_from("<I", w, 56)[0] == 0x94C9CEA8:
            level_block = w
            break
    if level_block is None:
        raise SystemExit("页3 里找不到水平仪母版块")

    ws_new = list(ws_h) + [level_block]
    hdr = bytearray(rec_h[:tbl])
    pos = 1 + len(ws_new) * 2
    offs_new, body = [], bytearray()
    for w in ws_new:
        offs_new.append(pos)
        body.extend(w)
        pos += len(w)
    new_w_end = tbl + pos
    new_r_len = new_w_end + len(tail)
    struct.pack_into("<III", hdr, 0x1C, new_w_end, new_r_len, new_r_len)
    rec_new = bytes(hdr) + bytes([len(ws_new)]) + struct.pack("<%dH" % len(ws_new), *offs_new) \
        + bytes(body) + bytes(tail)

    payload = struct.pack("<I", TAG | U.SLOT_HIST) + rec_new
    payload += b"\x00" * ((-len(payload)) % 4)

    # 自检
    t3, we3, rl3, c3, o3, ws3, tail3 = U.parse(rec_new)
    assert c3 == len(ws_new) and we3 == new_w_end and rl3 == new_r_len, "自检失败"
    assert ws3[-1] == level_block and all(ws3[i] == ws_h[i] for i in range(len(ws_h))), "块不自检"
    info = ("cnt %d->%d  w_end 0x%X->0x%X  r_len 0x%X->0x%X  tail=%d  载荷 %d B"
            % (cnt, c3, w_end, we3, r_len, rl3, len(tail3), len(payload)))
    return payload, info


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--resid", type=lambda s: int(s, 0), default=TAG | U.SLOT_HIST)
    ap.add_argument("--at", type=lambda s: int(s, 0), default=0x1470000)
    a = ap.parse_args()

    payload, info = build_dual_page2()
    print("[构建] " + info)

    pid = R.pid()
    lib = R.module_base(pid, "libObj.so")
    if not lib:
        raise SystemExit("libObj 基址拿不到")

    # 找模块代码基址：读 H0 跳板字面量（fixup=6）
    w = R.read_mem(pid, lib + 0x5E979A + 6, 4)
    code = struct.unpack("<I", w)[0] & ~1
    print("[模块] 代码基址 0x%08X" % code)

    old_res = struct.unpack("<I", R.read_mem(pid, code + POOL_RESID, 4))[0]
    old_pl = struct.unpack("<I", R.read_mem(pid, code + POOL_PAYLOAD, 4))[0]
    print("[池字] res_id 0x%08X -> 0x%08X ；载荷 0x%08X -> 0x%08X"
          % (old_res, a.resid, old_pl, lib + a.at))

    # 新载荷写进 bss 空区
    R.write_mem(pid, lib + a.at, payload)
    back = R.read_mem(pid, lib + a.at, len(payload))
    print("[载荷] 写 %d B 到 0x%08X  回读%s" % (len(payload), lib + a.at,
                                            "一致" if back == payload else "不一致！"))
    if back != payload:
        raise SystemExit("载荷写入不一致，停止")

    # 改池字
    R.write_mem(pid, code + POOL_RESID, struct.pack("<I", a.resid))
    R.write_mem(pid, code + POOL_PAYLOAD, struct.pack("<I", lib + a.at))
    nr = struct.unpack("<I", R.read_mem(pid, code + POOL_RESID, 4))[0]
    np_ = struct.unpack("<I", R.read_mem(pid, code + POOL_PAYLOAD, 4))[0]
    print("[池字] 回读 res_id 0x%08X  载荷 0x%08X  %s"
          % (nr, np_, "一致" if (nr == a.resid and np_ == lib + a.at) else "不一致！"))

    # arm
    R.write_mem(pid, lib + SCRATCH_OFF, struct.pack("<I", 1))
    print("[arm] 便签 +0 = %d" % struct.unpack("<I", R.read_mem(pid, lib + SCRATCH_OFF, 4))[0])


if __name__ == "__main__":
    main()