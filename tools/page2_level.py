"""联机：页2（直方图页）加/换水平仪元素 —— 只换元素 id，不动结构。

用法：
  # 单变量判定实验：把页2 的 w6（母版 D107，原生直方图槽）换成水平仪元素
  python tools\\page2_level.py --widx 6 --elem 0x94C9CEA8
  # 回到熟悉的 D114 槽（上一轮做过，静态）
  python tools\\page2_level.py --widx 9 --elem 0x94C9CEA8
  # 还原（元素 id 从固件文件重新读，不靠记忆）
  python tools\\page2_level.py --restore --widx 9
  加 --apply 才写内存；默认只构建+自检+打印计划。

约束：
  * 只改 60 B 母版块的末 4 字节元素 id；记录长度 / cnt / w_end / r_len / tail 全不变
  * 差异字节必须正好 4；反解析后其它块必须逐字节相同
"""
import argparse
import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "ram"))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import a7c_uxc_dual as U  # noqa: E402

SCRATCH_OFF = 0x1468C00
POOL_RESID = 0x208
POOL_PAYLOAD = 0x20C
RESID_BASE = 0x02008000          # res_id = 0x02008000 | 槽号（钩子比这个）
TAG_BASE = 0x7E008000            # 载荷首字 = 0x7E008000 | 槽号
PAYLOAD_AT = 0x1470000


def build(widx, to_elem):
    uxc = U.UXC.read_bytes()
    rec, _ = U.extract(uxc, U.SLOT_HIST)
    tbl, w_end, r_len, cnt, offs, ws, tail = U.parse(rec)
    w = ws[widx]
    if len(w) != 60:
        raise SystemExit("w%d 不是 60 B（%d）" % (widx, len(w)))
    master = struct.unpack_from("<I", w, 4)[0]
    cur = struct.unpack_from("<I", w, 56)[0]

    rec2 = bytearray(rec)
    at = tbl + offs[widx] + 56
    struct.pack_into("<I", rec2, at, to_elem)
    diff = [i for i in range(len(rec)) if rec[i] != rec2[i]]
    if len(diff) != 4:
        raise SystemExit("自检失败：差异字节数 %d（应为 4）" % len(diff))

    payload = struct.pack("<I", TAG_BASE | U.SLOT_HIST) + bytes(rec2)
    payload += b"\x00" * ((-len(payload)) % 4)

    t2, we2, rl2, c2, o2, ws2, tail2 = U.parse(bytes(rec2))
    assert (t2, we2, rl2, c2) == (tbl, w_end, r_len, cnt), "反解析结构不一致"
    assert struct.unpack_from("<I", ws2[widx], 56)[0] == to_elem, "元素未生效"
    assert all(ws2[i] == ws[i] for i in range(cnt) if i != widx), "其它块被改动"
    assert tail2 == tail, "尾部被改动"

    info = ("页2 记录 %d B；w%d 母版 %08X 元素 %08X -> %08X（记录内 +0x%X）；"
            "cnt=%d w_end=0x%X r_len=0x%X 不变；载荷 %d B"
            % (len(rec), widx, master, cur, to_elem, at, cnt, w_end, r_len, len(payload)))
    return payload, info


def apply(payload):
    import ram_dualhud as R
    pid = R.pid()
    lib = R.module_base(pid, "libObj.so")
    if not lib:
        raise SystemExit("libObj 基址拿不到")
    w = R.read_mem(pid, lib + 0x5E979A + 6, 4)
    code = struct.unpack("<I", w)[0] & ~1
    print("[模块] libObj=0x%08X  code=0x%08X" % (lib, code))
    old_res = struct.unpack("<I", R.read_mem(pid, code + POOL_RESID, 4))[0]
    old_pl = struct.unpack("<I", R.read_mem(pid, code + POOL_PAYLOAD, 4))[0]
    print("[池字] 原 res_id=0x%08X 载荷=0x%08X" % (old_res, old_pl))

    R.write_mem(pid, lib + PAYLOAD_AT, payload)
    if R.read_mem(pid, lib + PAYLOAD_AT, len(payload)) != payload:
        raise SystemExit("载荷回读不一致，停止")
    print("[载荷] %d B -> 0x%08X 回读一致" % (len(payload), lib + PAYLOAD_AT))

    resid = RESID_BASE | U.SLOT_HIST
    R.write_mem(pid, code + POOL_RESID, struct.pack("<I", resid))
    R.write_mem(pid, code + POOL_PAYLOAD, struct.pack("<I", lib + PAYLOAD_AT))
    n1 = struct.unpack("<I", R.read_mem(pid, code + POOL_RESID, 4))[0]
    n2 = struct.unpack("<I", R.read_mem(pid, code + POOL_PAYLOAD, 4))[0]
    if n1 != resid or n2 != lib + PAYLOAD_AT:
        raise SystemExit("池字回读不一致，停止")
    print("[池字] res_id=0x%08X 载荷=0x%08X 一致" % (n1, n2))

    R.write_mem(pid, lib + SCRATCH_OFF, struct.pack("<I", 1))
    print("[arm] 便签+0 = %d" % struct.unpack("<I",
          R.read_mem(pid, lib + SCRATCH_OFF, 4))[0])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--widx", type=int, default=9)
    ap.add_argument("--elem", default="0x94C9CEA8")
    ap.add_argument("--restore", action="store_true")
    ap.add_argument("--apply", action="store_true")
    a = ap.parse_args()
    if a.restore:
        # 从固件文件里取该块原始元素 id，绝不凭记忆
        uxc = U.UXC.read_bytes()
        rec, _ = U.extract(uxc, U.SLOT_HIST)
        tbl, _, _, cnt, offs, ws, _ = U.parse(rec)
        to = struct.unpack_from("<I", ws[a.widx], 56)[0]
        print("[还原] w%d 目标元素取自固件文件：0x%08X" % (a.widx, to))
    else:
        to = int(a.elem, 0)
    payload, info = build(a.widx, to)
    print("[构建] " + info)
    if a.apply:
        apply(payload)
    else:
        print("[dry-run] 未写内存")


if __name__ == "__main__":
    main()