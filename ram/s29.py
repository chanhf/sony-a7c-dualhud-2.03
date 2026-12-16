# -*- coding: utf-8 -*-
"""s29.py - 页 3（槽 0x29）记录替换。v2：按 B92 改成"先探测、后使用"。

布局（都在 libObj .text 尾部零区，且都落在本次已证明可写的页内）：
  桩   46 B   -> libObj + 0x1192A00
  载荷 2792 B -> libObj + 0x1192B00
  便签 1 KB   -> libObj + 0x1468000（桩在里面累加换指针次数）

命令：
  preflight              只读 + 4 字节回环探测，不改任何状态
  stage --payload <bin>  写载荷并回读校验
  install                装桩（要求 preflight 全绿、补丁点为原厂字节）
  status                 补丁点 / 计数 / 缓冲 tag
  restore                还原补丁点、清桩区与便签
"""
import argparse, os, struct, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ram_dualhud as R

LO = "libObj.so"
SITE_OFF    = 0x5E979A
SITE_ORIG   = bytes.fromhex("26f055ff")     # bl 0x610648
CAVE_OFF    = 0x01192A00                     # 桩区（本次已证明可写）
BUF_OFF     = 0x01192B00                     # 载荷区
CAVE_JUMP   = bytes.fromhex("a9f331d9")      # bl 0x1192A00 - (0x5E979A+4)，由 bl_encoding 自检
SCRATCH_OFF, SCRATCH_SIZE = 0x1468000, 0x400
BUF_SIZE = 0x1000
ROOT = R.ROOT
PROBE = os.path.join(ROOT, "out", "probe_swap29.bin")
MARK_SCR, MARK_BUF = (0xDEAD0007).to_bytes(4, "little"), (0xDEAD000B).to_bytes(4, "little")
WANT_TAG = 0x02008029
MAGIC = 0xA5A5C3C3

def ctx():
    pid = R.pid()
    if not pid: raise SystemExit("拿不到 pid（相机没连上？）")
    lo = R.module_base(pid, LO)
    if not lo: raise SystemExit("拿不到 libObj 基址")
    return pid, lo

def bl_encoding(site, target):
    """算 Thumb-2 BL 的 4 字节编码（site 是 BL 指令地址，target 是函数地址）"""
    off = target - (site + 4)
    if off < 0: off += 1 << 32
    s = (off >> 24) & 1
    i1 = (off >> 23) & 1
    i2 = (off >> 22) & 1
    imm10 = (off >> 12) & 0x3FF
    imm11 = (off >> 1) & 0x7FF
    j1 = 1 ^ (i1 ^ s); j2 = 1 ^ (i2 ^ s)
    h1 = 0xF000 | (s << 10) | imm10
    h2 = 0xD000 | (j2 << 11) | (j1 << 13) | imm11
    return struct.pack("<HH", h1, h2)

def probe_page(pid, addr, label):
    """4 字节写-读回环。失败只说明该页不可写，不做后续读。"""
    try:
        old = R.read_mem(pid, addr, 4)
        if len(old) != 4: print("  %-10s 读失败（长度 %d）" % (label, len(old))); return False
        R.write_mem(pid, addr, struct.pack("<I", MAGIC))
        back = R.read_mem(pid, addr, 4)
        ok = len(back) == 4 and struct.unpack("<I", back)[0] == MAGIC
        R.write_mem(pid, addr, old)
        print("  %-10s %#x  回环 %s" % (label, addr, "通过" if ok else "失败"))
        return ok
    except Exception as e:
        print("  %-10s %#x  异常 %s" % (label, addr, e)); return False

def cmd_preflight(a):
    pid, lo = ctx()
    print("pid=%d libObj=%#x" % (pid, lo))
    site = R.read_mem(pid, lo + SITE_OFF, 4)
    print("  补丁点     %#x  %s" % (lo + SITE_OFF, site.hex() + ("  原厂" if site == SITE_ORIG else "  非原厂")))
    head = R.read_mem(pid, lo + BUF_OFF, 4)
    print("  载荷区 tag %s" % head.hex())
    ok1 = probe_page(pid, lo + CAVE_OFF, "桩区")
    ok2 = probe_page(pid, lo + BUF_OFF + 0x100, "载荷区")
    ok3 = probe_page(pid, lo + SCRATCH_OFF, "便签")
    print("结论：%s" % ("全绿，可以装" if (ok1 and ok2 and ok3 and site == SITE_ORIG) else "有红，不要装"))
    return 0 if (ok1 and ok2 and ok3 and site == SITE_ORIG) else 4

def build(scratch, buf, stub=None):
    code = bytearray(open(stub or PROBE, "rb").read())
    # 便签占位必须有；缓冲占位只有"换指针"类桩才有（中继桩没有）
    if code.count(MARK_SCR) != 1: raise SystemExit("桩便签占位异常")
    code = code.replace(MARK_SCR, scratch.to_bytes(4, "little"))
    if MARK_BUF in code:
        if code.count(MARK_BUF) != 1: raise SystemExit("桩缓冲占位异常")
        code = code.replace(MARK_BUF, buf.to_bytes(4, "little"))
    if len(code) == 46:  # 仅 46 B 老桩在固定 +34 放槽位比较常量；其它桩布局不同
        assert struct.unpack_from("<I", code, 34)[0] == WANT_TAG
    return bytes(code)

def cmd_stage(a):
    pid, lo = ctx(); buf = lo + BUF_OFF
    data = open(a.payload, "rb").read()
    if len(data) > BUF_SIZE: raise SystemExit("载荷 %d B 超缓冲" % len(data))
    print("载荷 %s  %d B -> %#x（尾部 %#x）" % (os.path.basename(a.payload), len(data), buf, buf + len(data) - 1))
    print("  tag=%#010x" % struct.unpack_from("<I", data, 0)[0])
    R.write_mem(pid, buf, data)
    print("  回读一致:", R.read_mem(pid, buf, len(data)) == data)

def cmd_install(a):
    pid, lo = ctx()
    cave, site, scratch, buf = lo+CAVE_OFF, lo+SITE_OFF, lo+SCRATCH_OFF, lo+BUF_OFF
    code = build(scratch, buf, a.stub)
    jump = bl_encoding(site, cave)
    print("pid=%d libObj=%#x\n  桩区=%#x\n  载荷=%#x\n  便签=%#x\n  跳转=%s" % (pid, lo, cave, buf, scratch, jump.hex()))
    if jump != CAVE_JUMP:
        raise SystemExit("跳转编码自检失败：算出 %s，应是 %s" % (jump.hex(), CAVE_JUMP.hex()))
    if a.no_payload:
        print("  计数桩：不查载荷、不改记录指针")
    else:
        lt = struct.unpack("<I", R.read_mem(pid, buf, 4))[0]
        print("  载荷 tag=%#010x（桩要 %#010x）" % (lt, WANT_TAG))
        if (lt & 0xFFFF) != (WANT_TAG & 0xFFFF): raise SystemExit("槽位不匹配，别装")
    cur = R.read_mem(pid, site, 4)
    if cur != SITE_ORIG: raise SystemExit("补丁点现值 %s != 原厂 %s" % (cur.hex(), SITE_ORIG.hex()))
    print("  补丁点原厂字节 OK")
    if R.read_mem(pid, cave, len(code)) != b"\x00"*len(code): raise SystemExit("桩区非全零")
    print("  桩区 %d B 全零" % len(code))
    if a.dry_run: print("dry-run：未写入"); return
    R.write_mem(pid, cave, code)
    back = R.read_mem(pid, cave, len(code))
    if back != code:
        print("  桩回读不一致：写入 %s / 读回 %s" % (code[:8].hex(), back[:8].hex()))
        raise SystemExit("桩回读不一致，未改补丁点，相机行为未变")
    print("  桩写入回读一致")
    R.write_mem(pid, site, jump)
    if R.read_mem(pid, site, 4) != jump: raise SystemExit("补丁点回读不一致")
    print("  补丁点已改写 -> bl 桩")

def cmd_status(a):
    pid, lo = ctx()
    site = R.read_mem(pid, lo+SITE_OFF, 4)
    print("补丁点 %s (%s)" % (site.hex(), "已挂钩" if site == CAVE_JUMP else ("原厂" if site == SITE_ORIG else "未知")))
    cnt, h = struct.unpack("<II", R.read_mem(pid, lo+SCRATCH_OFF, 8))
    print("换指针次数=%d 末次句柄=%#x" % (cnt, h))
    print("载荷头 8 B: %s" % R.read_mem(pid, lo+BUF_OFF, 8).hex())

def cmd_restore(a):
    pid, lo = ctx()
    R.write_mem(pid, lo+SITE_OFF, SITE_ORIG)
    print("补丁点还原", "OK" if R.read_mem(pid, lo+SITE_OFF, 4) == SITE_ORIG else "失败")
    n = 0x100  # 桩区到载荷区之间的整个洞穴间隔（CAVE 0x...A00 -> BUF 0x...B00）
    R.write_mem(pid, lo+CAVE_OFF, b"\x00"*n)
    print("桩区清零", "OK" if R.read_mem(pid, lo+CAVE_OFF, n) == b"\x00"*n else "失败")
    R.write_mem(pid, lo+SCRATCH_OFF, b"\x00"*SCRATCH_SIZE)
    print("便签清零", "OK" if R.read_mem(pid, lo+SCRATCH_OFF, 0x20) == b"\x00"*0x20 else "失败")

def main():
    ap = argparse.ArgumentParser(); sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("preflight").set_defaults(f=cmd_preflight)
    s = sub.add_parser("stage"); s.add_argument("--payload", required=True); s.set_defaults(f=cmd_stage)
    i = sub.add_parser("install"); i.add_argument("--dry-run", action="store_true")
    i.add_argument("--stub", default=None); i.add_argument("--no-payload", action="store_true"); i.set_defaults(f=cmd_install)
    sub.add_parser("status").set_defaults(f=cmd_status)
    sub.add_parser("restore").set_defaults(f=cmd_restore)
    args = ap.parse_args(); args.f(args)

if __name__ == "__main__":
    main()
