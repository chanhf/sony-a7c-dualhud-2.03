"""在目标进程内存里按字节签名搜索（只读）。

思路：uxc 文件头 24 字节足够独特，若加载器把整块读进堆，就能被搜到。
找到后可直接核对 +0x0C 槽数、rec_base 是否等于 0xc0、0x29 槽记录的 w_end。

用法:
  python -B ram/scan_blob.py --lo 0x08558000 --hi 0x08e26000 --chunk 0x6000
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import ram_dualhud as R  # noqa: E402

UXC = os.path.join(R.ROOT, "fw", "viewStlrec.uxc")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lo", required=True)
    ap.add_argument("--hi", required=True)
    ap.add_argument("--chunk", default="0x6000")
    ap.add_argument("--sig-len", default="24")
    ap.add_argument("--sig-hex", default=None, help="自定义签名（十六进制），给了就不用 uxc 文件头")
    ap.add_argument("--tag", default="scan")
    args = ap.parse_args()
    lo, hi = int(args.lo, 0), int(args.hi, 0)
    chunk = int(args.chunk, 0)
    if args.sig_hex:
        sig = bytes.fromhex(args.sig_hex.replace(" ", ""))
    else:
        sig = open(UXC, "rb").read(int(args.sig_len, 0))

    pid = R.pid()
    if not pid:
        raise SystemExit("拿不到 pid")
    print("pid=%d  范围 %#x-%#x (%.1f KB)  chunk=%#x  签名=%s"
          % (pid, lo, hi, (hi - lo) / 1024.0, chunk, sig.hex()))

    hits = []
    a = lo
    n = 0
    while a < hi:
        size = min(chunk, hi - a)
        buf = R.read_mem(pid, a, size)
        n += 1
        if len(buf) != size:
            print("  %#x 读失败（%d/%d）" % (a, len(buf), size))
            a += size
            continue
        i = buf.find(sig)
        while i >= 0:
            hits.append(a + i)
            i = buf.find(sig, i + 1)
        if n % 25 == 0:
            print("  ... %#x  已扫 %.1f KB  命中 %d"
                  % (a, (a - lo) / 1024.0, len(hits)))
        a += size

    print("扫描完成，块数 %d，命中 %d" % (n, len(hits)))
    for h in hits:
        print("  命中 @ %#x" % h)
    return 0 if hits else 1


if __name__ == "__main__":
    raise SystemExit(main())
