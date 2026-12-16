r"""运行时只读取证：在 A7C 内存里找元素实例。

设计约束（吃过亏，见 KNOWN_BUGS B39 / B84 / B85）：
  * 一次收发上限 65536 B，hex 会膨胀 2 倍 => 单次读取不得超过约 24 KB，本脚本默认 6144 B。
  * 整读 /proc/pid/maps 会读死会话 => 只用 awk 过滤出 rw 段的第一列。
  * 读大块失败会把整条 USB 踢掉（要拔电池）=> 默认只扫调用者指定的单个区域，绝不自动全量爬。
  * 全程只读：只用 dd 读 /proc/pid/mem，不做任何写。

用法（先看段表，再单段扫，不要一上来就扫全网）：
  python ram\scan_inst.py maps
  python ram\scan_inst.py scan --lo 0x16000 --hi 0x257000
  python ram\scan_inst.py scan --lo 0x16000 --hi 0x257000 --vt 0xB28788,0xB3A5E0
  python ram\scan_inst.py dump --addr 0x1234560 --len 256
  python ram\scan_inst.py --dry maps        # 只打印将要执行的命令，不连相机

vtable 相对值（vu2 2.03，来自 A-20，已用运行时实测交叉验证）：
  histo    0xB3A5E0     lvl 0xB28788     lvlmatch 0xB25D08     基础控件 0xB35EE8
注意：运行时对象里存的是 base + 相对值，脚本会自动加 vu2 基址。
"""
import argparse
import re
import struct
import sys

sys.path.insert(0, r"D:\fw203\touch_probe")
try:
    import cam  # noqa: E402
except Exception as _e:  # 允许 --dry 在没有会话的环境里跑
    cam = None
    _CAM_ERR = _e
else:
    _CAM_ERR = None

CHUNK = 6144          # 单次读取字节数，留足余量（24 KB 上限）
MAX_TOTAL = 8 << 20   # 单次调用扫描上限 8 MB，超过就拒绝
VT = {"histo": 0xB3A5E0, "lvl": 0xB28788, "lvlmatch": 0xB25D08, "ctrl": 0xB35EE8}


def sh(cmd, tag, timeout=60):
    if cam is None:
        raise RuntimeError("没有可用会话: %r" % (_CAM_ERR,))
    return cam.send(cmd, tag, timeout=timeout)


def pid_of(name="im.elf"):
    r = sh("busybox pidof " + name, "pid")
    t = re.sub(r"[^0-9]", "", (r.get("output") or ""))
    return int(t) if t else None


def base_of(pid, needle):
    r = sh("busybox grep %s /proc/%d/maps" % (needle, pid), "maps")
    best = None
    for line in (r.get("output") or "").splitlines():
        f = line.split()
        if len(f) < 6 or needle not in f[-1]:
            continue
        lo = int(f[0].split("-")[0], 16)
        off = int(f[2], 16)
        if off == 0 and best is None:
            best = lo
    return best


def cmd_rd(pid, addr, n):
    return ("busybox dd if=/proc/%d/mem bs=1 skip=%d count=%d 2>/dev/null|busybox xxd -p"
            % (pid, addr, n))


def rd(pid, addr, n, timeout=90):
    r = sh(cmd_rd(pid, addr, n), "r%x" % addr, timeout=timeout)
    h = "".join(c for c in (r.get("output") or "") if c in "0123456789abcdefABCDEF")
    return bytes.fromhex(h) if h else b""


def cmd_maps(pid):
    return "busybox awk '/rw-p/{print $1}' /proc/%d/maps" % pid


def cmd_mods(pid):
    # 只取「文件支持的段」和「可执行段」，用来发现"被注入的模块"；限行数避免输出过大（B39 教训）
    return ("busybox awk '$6 ~ /\\//{print $1, $2, $6}' /proc/%d/maps | busybox head -n 120"
            % pid)


def do_mods(dry):
    if dry:
        print("[dry] " + cmd_mods(157))
        return 0
    p = pid_of()
    print("pid:", p)
    if not p:
        return 1
    r = sh(cmd_mods(p), "mods")
    for line in (r.get("output") or "").splitlines():
        print("  " + line.strip())
    return 0


def do_maps(dry):
    if dry:
        p = 157
        print("[dry] " + cmd_maps(p))
        return 0
    p = pid_of()
    print("pid:", p)
    if not p:
        return 1
    r = sh(cmd_maps(p), "rwmaps")
    for line in (r.get("output") or "").splitlines():
        line = line.strip()
        if "-" not in line:
            continue
        lo, hi = line.split("-")[:2]
        try:
            lo, hi = int(lo, 16), int(hi, 16)
        except ValueError:
            continue
        print("  %#010x-%#010x  %8.1f KB" % (lo, hi, (hi - lo) / 1024.0))
    return 0


def do_scan(dry, lo, hi, vts, chunk, limit_mb):
    size = hi - lo
    if size <= 0:
        print("区间非法")
        return 2
    if size > limit_mb << 20:
        print("区间 %.1f MB 超过上限 %d MB，先分段再扫（读大块会踢掉 USB）"
              % (size / 1048576.0, limit_mb))
        return 2
    targets = {}
    for name in vts:
        if name not in VT:
            print("未知 vtable 名 %s，可选 %s" % (name, list(VT)))
            return 2
        targets[name] = VT[name]

    if dry:
        p = 157
        base = 0x16BB1000
        print("[dry] pid=%d  vu2 base=%#x" % (p, base))
        for n, v in targets.items():
            print("[dry] 目标 %-8s 运行时值 %#010x" % (n, base + v))
        n = 0
        a = lo
        while a < hi and n < 3:
            print("[dry] " + cmd_rd(p, a, min(chunk, hi - a)))
            a += chunk
            n += 1
        print("[dry] ... 共 %d 次读取" % ((size + chunk - 1) // chunk))
        return 0

    p = pid_of()
    if not p:
        print("找不到 im.elf")
        return 1
    base = base_of(p, "viewUnified2.so")
    if not base:
        print("找不到 viewUnified2.so 基址（可能没起视图）")
        return 1
    pat = {n: struct.pack("<I", (base + v) & 0xFFFFFFFF) for n, v in targets.items()}
    print("pid=%d  vu2=%#x" % (p, base))
    for n, v in targets.items():
        print("  目标 %-8s 运行时值 %#010x" % (n, (base + v) & 0xFFFFFFFF))
    hits = []
    a = lo
    done = 0
    while a < hi:
        n = min(chunk, hi - a)
        b = rd(p, a, n)
        if len(b) != n:
            print("  !! %#x 读到 %d/%d 字节，停止该段（不重试，避免踢 USB）" % (a, len(b), n))
            break
        for name, pt in pat.items():
            i = b.find(pt)
            while i >= 0:
                hits.append((a + i, name))
                i = b.find(pt, i + 1)
        a += n
        done += n
        if done % (chunk * 16) < chunk:
            print("  .. %#x  (%.0f%%)" % (a, done * 100.0 / size))
    print("命中 %d 处" % len(hits))
    for addr, name in hits:
        print("  %#010x  %s" % (addr, name))
    return 0


def do_verify(dry, items):
    """逐点比对内存字节与磁盘固件原字节，用来发现 preload 模块是否改写了锚点。"""
    import os
    rows = []
    for spec in items:
        if ":" not in spec:
            print("格式应为 文件:偏移(,字节数)，如 viewUnified2.so:0x1AE89A")
            return 2
        fn, off = spec.split(":", 1)
        off = int(off, 0)
        path = os.path.join("fw", fn)
        if not os.path.exists(path):
            print("找不到 %s" % path)
            return 2
        with open(path, "rb") as f:
            f.seek(off)
            rows.append((fn, off, f.read(8)))
    if dry or cam is None:
        for fn, off, b in rows:
            print("[dry] 期望 %-20s +%#08x  %s" % (fn, off, b.hex(" ")))
        print("[dry] 将用上面每个地址的运行时值逐一比对（vu2 用 vu2 基址，libObj 用 libObj 基址）")
        return 0
    p = pid_of()
    if not p:
        return 1
    bases = {"viewUnified2.so": base_of(p, "viewUnified2.so"), "libObj.so": base_of(p, "libObj.so")}
    bad = 0
    for fn, off, want in rows:
        base = bases.get(fn)
        if not base:
            print("  %-20s 基址未知" % fn)
            bad += 1
            continue
        got = rd(p, base + off, len(want))
        ok = got == want
        print("  %s %-20s +%#08x  内存=%s  磁盘=%s"
              % ("OK  " if ok else "差异", fn, off, got.hex(" ") or "(读空)", want.hex(" ")))
        if not ok:
            bad += 1
    print("差异 %d 处%s" % (bad, "" if bad == 0 else "  <= preload 可能改了这些锚点"))
    return 0


def do_dump(dry, addr, n):
    if n > 24000:
        print("单次 dump 不得超过 24000 B")
        return 2
    if dry or cam is None:
        print("[dry] " + cmd_rd(157, addr, n))
        return 0
    p = pid_of()
    b = rd(p, addr, n)
    print("%#x  读到 %d 字节" % (addr, len(b)))
    for k in range(0, len(b), 16):
        row = b[k:k + 16]
        txt = "".join(chr(c) if 32 <= c < 127 else "." for c in row)
        print("  %#010x  %-47s  %s" % (addr + k, row.hex(" "), txt))
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry", action="store_true", help="只打印命令，不连相机")
    sub = ap.add_subparsers(dest="op", required=True)
    sub.add_parser("maps")
    sub.add_parser("mods")
    s = sub.add_parser("scan")
    s.add_argument("--lo", required=True, type=lambda x: int(x, 0))
    s.add_argument("--hi", required=True, type=lambda x: int(x, 0))
    s.add_argument("--vt", default="lvl,histo")
    s.add_argument("--chunk", type=int, default=CHUNK)
    s.add_argument("--limit-mb", type=int, default=8)
    v = sub.add_parser("verify")
    v.add_argument("--item", action="append", default=[], help="文件:偏移，可多次给")
    d = sub.add_parser("dump")
    d.add_argument("--addr", required=True, type=lambda x: int(x, 0))
    d.add_argument("--len", type=int, default=128)
    a = ap.parse_args()

    if a.op == "maps":
        return do_maps(a.dry)
    if a.op == "mods":
        return do_mods(a.dry)
    if a.op == "scan":
        vts = [x.strip() for x in a.vt.split(",") if x.strip()]
        if a.chunk > 16384:
            print("chunk 过大（上限 16384）")
            return 2
        return do_scan(a.dry, a.lo, a.hi, vts, a.chunk, a.limit_mb)
    if a.op == "verify":
        items = a.item or ["viewUnified2.so:0x1AE89A", "viewUnified2.so:0x188BE8",
                           "viewUnified2.so:0x1AED6C", "libObj.so:0x5E979A"]
        return do_verify(a.dry, items)
    return do_dump(a.dry, a.addr, a.len)


if __name__ == "__main__":
    raise SystemExit(main())