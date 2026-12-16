"""现场取数（只读）：pid / 模块基址 / 补丁点现值 / 便签计数。

按 B39：整读 /proc/pid/maps 会读死会话，这里只用 grep 过滤单模块的几行。
"""
import os
import re
import struct
import sys

sys.path.insert(0, r"D:\fw203\touch_probe")
import cam  # noqa: E402

SITE_OFF = 0x5E979A
SITE_ORIG = bytes.fromhex("26f055ff")
SCRATCH_OFF = 0x1468000


def sh(cmd, tag, timeout=45):
    return cam.send(cmd, tag, timeout=timeout)


def pid_of(name="im.elf"):
    r = sh("busybox pidof " + name, "pid")
    t = re.sub(r"[^0-9]", "", (r.get("output") or ""))
    return int(t) if t else None


def base_of(p, needle):
    r = sh("busybox grep %s /proc/%d/maps" % (needle, p), "maps")
    best = None
    for line in (r.get("output") or "").splitlines():
        f = line.split()
        if len(f) < 6 or needle not in f[-1]:
            continue
        lo = int(f[0].split("-")[0], 16)
        off = int(f[2], 16)
        if off == 0 and best is None:
            best = lo
        print("   %s  off=%#x  %s" % (f[0], off, f[1]))
    return best


def rd(p, addr, n):
    r = sh("busybox dd if=/proc/%d/mem bs=1 skip=%d count=%d 2>/dev/null|busybox xxd -p"
           % (p, addr, n), "r%x" % addr, timeout=60)
    h = "".join(c for c in (r.get("output") or "") if c in "0123456789abcdefABCDEF")
    return bytes.fromhex(h) if h else b""


def main():
    p = pid_of()
    print("pid:", p)
    if not p:
        return 1
    print("libObj.so 段:")
    lo = base_of(p, "libObj.so")
    print("libObj base: %s" % (hex(lo) if lo else "未找到"))
    print("viewUnified2.so 段:")
    vu = base_of(p, "viewUnified2.so")
    print("vu2 base: %s" % (hex(vu) if vu else "未找到"))
    if not lo:
        return 1
    site = rd(p, lo + SITE_OFF, 4)
    print("补丁点 %#x 现值: %s  原厂: %s  %s"
          % (lo + SITE_OFF, site.hex(" "), SITE_ORIG.hex(" "),
             "已挂钩!" if site != SITE_ORIG else "原样"))
    sc = rd(p, lo + SCRATCH_OFF, 8)
    if len(sc) == 8:
        c, h = struct.unpack("<II", sc)
        print("便签 计数=%d 末次句柄=%#x" % (c, h))
    else:
        print("便签读取失败")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
