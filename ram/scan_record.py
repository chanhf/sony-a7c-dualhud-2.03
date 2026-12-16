r"""在 im.elf 里"找"版式记录：纯读，不写一个字节，也不需要代码洞穴。

为什么不挂钩：本机 libObj 基址 0x06408000，getResID 入口在 0x06C69120，
参考项目那个洞穴 0x754F800 距它 85 MB，b.w 的 ±16 MB 够不着；窗口内只有线程栈可执行，
往栈里写 stub 风险太大。反过来，记录本身是数据，只要能找到地址就能原地改——
于是先按内容把记录扫出来。

判据：记录里 +0x18/+0x1C/+0x20 三个字段是 tbl/w_end/r_len，组合极难偶然命中；
命中后再把 2785 字节整段与本地 uxc 里的原记录逐字节比对。

注意：单条命令的响应上限是 64 KiB，本工具因此用 28 KiB 分块（十六进制 56 KiB），
留 8 KiB 余量。超过上限会让服务端整场会话判失败（见 KNOWN_BUGS B12）。

python ram\scan_record.py            # 扫描候选区间
"""
import argparse
import os
import re
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
sys.path.insert(0, r"D:\fw203\touch_probe")

import cam  # noqa: E402
import uxc  # noqa: E402

CHUNK = 0x7000          # 28 KiB 原始数据 = 56 KiB 十六进制，卡在 64 KiB 响应上限内
NAMES = ["im.elf"]


def pid():
    r = cam.send("busybox pidof im.elf", "pidof")
    txt = re.sub(r"[^0-9]", "", r.get("output") or "")
    return int(txt) if txt else None


def maps(p):
    r = cam.send("busybox cat /proc/%d/maps" % p, "maps")
    out = []
    for L in (r.get("output") or "").strip().split("\n"):
        f = L.split()
        if len(f) < 5:
            continue
        lo, hi = [int(x, 16) for x in f[0].split("-")]
        out.append({"lo": lo, "hi": hi, "perm": f[1], "off": int(f[2], 16),
                    "path": f[5] if len(f) > 5 else ""})
    return out


def rd(p, addr, n):
    cmd = ("busybox dd if=/proc/%d/mem bs=4096 skip=%d count=%d 2>/dev/null|busybox xxd -p"
           % (p, addr >> 12, (n + 0xFFF) >> 12))
    r = cam.send(cmd, "rd")
    h = re.sub(r"[^0-9a-fA-F]", "", r.get("output") or "")
    return bytes.fromhex(h) if h else b""


def targets(segs):
    """按"最可能是版式记录缓存"的顺序排：libObj 的 .bss / .data 先扫。

    只扫可读不可执行的段：本机上那两百个 2 MB 的 rwxp 段是线程栈，
    里面不会放 2785 字节的版式记录，扫它们纯属浪费 380 MB 带宽。
    """
    def rank(s):
        if "libObj.so" in s["path"]:
            return 0
        if "viewUnified2.so" in s["path"]:
            return 1
        if not s["path"] and s["perm"] == "rw-p":
            return 2
        return 9
    cand = [s for s in segs if s["hi"] - s["lo"] >= 0x2000
            and "r" in s["perm"] and "x" not in s["perm"]]
    cand.sort(key=lambda s: (rank(s), -(s["hi"] - s["lo"])))
    return [s for s in cand if rank(s) < 9]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--slot", type=lambda s: int(s, 0), default=0x29)
    ap.add_argument("--max-mb", type=int, default=0, help="最多扫多少 MB，0=不限")
    a = ap.parse_args()

    p = pid()
    if not p:
        raise SystemExit("im.elf 没在跑")
    u = uxc.load(os.path.join(ROOT, "fw", "viewStlrec.uxc"))
    _, ln, rec = uxc.record(u, a.slot)
    tbl, w_end, r_len = (int.from_bytes(rec[0x18:0x1C], "little"),
                         int.from_bytes(rec[0x1C:0x20], "little"),
                         int.from_bytes(rec[0x20:0x24], "little"))
    sig = rec[0x18:0x24]           # tbl/w_end/r_len 十二字节
    print("pid %d  槽 %#x  r_len=%d  签名 %s" % (p, a.slot, r_len, sig.hex(" ")))

    segs = maps(p)
    todo = targets(segs)
    total = sum(s["hi"] - s["lo"] for s in todo)
    print("候选区间 %d 个 / %.1f MB" % (len(todo), total / 1048576))

    budget = a.max_mb * 1048576 if a.max_mb else None
    done = 0
    t0 = time.time()
    hits = []
    for s in todo:
        lo, hi = s["lo"], s["hi"]
        print("\n-- %#010x-%#010x %s %s (%.0f KB)" % (lo, hi, s["perm"],
              s["path"] or "(匿名)", (hi - lo) / 1024), flush=True)
        addr = lo
        carry = b""
        while addr < hi:
            if budget is not None and done >= budget:
                print("到达 --max-mb 预算，停下"); break
            buf = rd(p, addr, CHUNK)
            if not buf:
                addr += CHUNK
                done += CHUNK
                continue
            data = carry + buf          # 带上一块尾巴，避免签名跨块漏掉
            base = addr - len(carry)
            i = 0
            while True:
                i = data.find(sig, i)
                if i < 0:
                    break
                start = base + i - 0x18
                if start >= lo:
                    aligned = start & ~0xF
                    whole = rd(p, aligned, r_len + 0x40)
                    off = start - aligned
                    if whole[off:off + r_len] == rec:
                        print("  ** 命中 %#x（整段逐字节一致）" % start, flush=True)
                        hits.append(start)
                    else:
                        print("  签名命中但整段不符 @ %#x" % start, flush=True)
                i += 1
            carry = buf[-0x40:]
            addr += CHUNK
            done += CHUNK
            if (addr // CHUNK) % 8 == 0:
                el = time.time() - t0
                print("   %#x  %.1f MB  %.0f s  %.0f KB/s" % (addr, done / 1048576, el,
                      done / 1024 / max(el, 1)), flush=True)
        if hits:
            break

    print("\n扫描 %.1f MB，用时 %.0f s，命中 %d 处" % (done / 1048576, time.time() - t0, len(hits)))
    for h in hits:
        print("  %#x" % h)
    if hits:
        import json
        json.dump({"slot": a.slot, "addr": hits[0], "pid": p},
                  open(os.path.join(ROOT, "out", "record_addr.json"), "w"), indent=1)
        print("已写 out/record_addr.json")
    return 0 if hits else 2


if __name__ == "__main__":
    raise SystemExit(main())
