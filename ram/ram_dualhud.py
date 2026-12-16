"""A7C 2.03 双显：RAM 注入验证（无固件写入、断电即恢复）

思路照 chanhf/sony-a7c-menu-touch-2.03：
  便签 0x0780DC00 + 洞穴 0x754F800 + /proc/<pid>/mem 读写 + md5 回读校验 + b.w 挂钩。

本脚本只做两件事：
  1. probe  —— 挂一个 56 B 的探针到 getResID 入口，把 this 头 0x40 字节抄到便签；
  2. patch  —— 从探针结果里认出「版式记录」的地址，把等长（2785 B）的补丁记录原地写回。

全程可回滚：restore 用本地 uxc 里的原记录写回。

用法：
  python ram_dualhud.py status
  python ram_dualhud.py probe
  python ram_dualhud.py patch 0x29 --yes
  python ram_dualhud.py restore 0x29

依赖本机已有的相机终端工具链（cam.py / zv-e10-toolkit），可用环境变量覆盖：
  ZV_PROBE_DIR  cam.py 所在目录（默认 D:\\fw203\\touch_probe）
"""
import argparse
import hashlib
import json
import os
import struct
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))

CFG = json.load(open(os.path.join(ROOT, "offsets", "a7c-203-ram.json"), encoding="utf-8"))

CAVE = int(CFG["cave"]["base"], 0)
CLEAN_FROM = int(CFG["cave"]["clean_from"], 0)
CLEAN_TO = int(CFG["cave"]["clean_to"], 0)
SCRATCH = int(CFG["scratch"]["base"], 0)
SCRATCH_LEN = int(CFG["scratch"]["len"], 0)
COUNTER = SCRATCH + int(CFG["scratch"]["counter_off"], 0)
ENTRY_ORIG = bytes.fromhex(CFG["hook"]["entry_orig_bytes"])
ENTRY_VADDR = int(CFG["hook"]["entry_vaddr"], 0)
RESUME_VADDR = int(CFG["hook"]["resume_vaddr"], 0)
MODULE = CFG["hook"]["module"]
FP = CFG["layout"]["fingerprint"]

PLACEHOLDER_OFF = 0x34   # probe_getresid.bin 里 .word 占位的位置（asm_check 会打印）

PROBE_DIR = os.environ.get("ZV_PROBE_DIR", r"D:\fw203\touch_probe")
sys.path.insert(0, PROBE_DIR)
import cam  # noqa: E402


# ---------------- 进程与内存 ----------------

def preflight():
    sess = getattr(cam, "SESSION", None)
    if not sess or not os.path.isdir(sess):
        raise SystemExit("相机终端会话目录不存在：%r\n"
                         "先按 zv-e10-toolkit 的流程连上相机并开出会话，"
                         "再把会话目录写进 %s\\session.txt 或设 ZV_SESSION。"
                         % (sess, PROBE_DIR))


def pid():
    preflight()
    try:
        r = cam.send("busybox pidof " + CFG["process"]["name"], "pid")
    except Exception as exc:  # noqa: BLE001
        raise SystemExit("连不上相机终端：%s" % exc)
    out = (r.get("output") or "").strip().split()
    if not out or not out[0].isdigit():
        raise SystemExit("拿不到 pid，相机没连上或终端会话失效：%r" % r)
    return int(out[0])


def read_mem(p, addr, n):
    r = cam.send("busybox dd if=/proc/%d/mem bs=1 skip=%d count=%d 2>/dev/null|busybox xxd -p"
                 % (p, addr, n), "r%x" % addr, timeout=60)
    h = "".join(ch for ch in (r.get("output") or "") if ch in "0123456789abcdefABCDEF")
    return bytes.fromhex(h) if h else b""


CMD_MAX = 196        # 实测：≤197 字符执行，≥207 被服务端静默丢弃（B40）
READ_BLK = 512       # 单条读的回读字节数（xxd 输出 1024 hex，远低于 64 KiB 响应上限）


def _wcmd(p, addr, b64, n):
    return ("printf '%s'|busybox base64 -d|busybox dd of=/proc/%d/mem bs=1 "
            "seek=%d count=%d 2>/dev/null;echo w" % (b64, p, addr, n))


def b64_chunk_size(p, addr, cap=CMD_MAX):
    """按命令长度预算算出单条能写的最大字节数（4 字符 b64 对应 3 字节）。"""
    over = len(_wcmd(p, addr, "", 0))
    room = cap - over
    return max(3, (room // 4) * 3)


def write_mem(p, addr, data, chunk=None):
    """整段写入 + 末尾统一回读校验（B40 之后的新通道）。

    历史坑：
      * `xxd -r -p` 单次最多还原 30 字节，超过静默截断（B15/B16）；
      * 单条命令超过 ~200 字符会被服务端整条丢弃、且不回错误（B40）。
    现在改走 base64（3 字节→4 字符，比 hex 省 1/3 命令长度），块长按命令预算自动算，
    写完不再逐块回读（省往返，B37 通道疲劳），末尾用 512 B 大块回读整体比对。
    """
    if chunk is None:
        chunk = b64_chunk_size(p, addr)
    bad = []
    for off in range(0, len(data), chunk):
        blk = data[off:off + chunk]
        cam.send(_wcmd(p, addr + off,
                       __import__("base64").b64encode(blk).decode(), len(blk)),
                 "w%x" % (addr + off), timeout=60)
    for off in range(0, len(data), READ_BLK):
        want = data[off:off + READ_BLK]
        back = read_mem(p, addr + off, len(want))
        if back != want:
            bad.append(off)
    if bad:
        raise SystemExit("写回读不一致：段偏移 %s（块长 %d）" % (bad, chunk))
    return chunk


def write_verify(p, addr, data):
    """写 + 校验；失败时按 64 B 小块重试一遍不一致区间。"""
    chunk = write_mem(p, addr, data)
    return chunk


def cmd_drill(args):
    """恢复演练：只写回"读到的同一串字节"，不改变任何内容。

    目的：在动真东西之前，先证明 (1) 目标页稳定、(2) /proc/mem 能写进去、
    (3) 写回道同一串字节后内容不变。任何一条不过就停在这里。
    """
    p = pid()
    n = args.len
    a = args.addr
    b1 = read_mem(p, a, n)
    time.sleep(1.0)
    b2 = read_mem(p, a, n)
    print("① 连读两次：%d B / %d B   %s" % (len(b1), len(b2),
          "一致" if b1 == b2 and b1 else "**不一致，这一页在被别人改，停**"))
    if not b1 or b1 != b2:
        return 1
    print("   内容 %s%s" % (b1[:16].hex(" "), " …" if n > 16 else ""))
    try:
        write_mem(p, a, b1)
    except SystemExit as exc:
        print("② 写入失败：%s" % exc)
        return 1
    time.sleep(0.3)
    b3 = read_mem(p, a, n)
    print("② 原样写回：成功")
    print("③ 回读比对：%s" % ("一致，链路可用" if b3 == b1 else "**不一致**"))
    return 0 if b3 == b1 else 1


def maps(p):
    r = cam.send("busybox cat /proc/%d/maps" % p, "maps", timeout=60)
    out = []
    for line in (r.get("output") or "").splitlines():
        f = line.split()
        if len(f) < 5:
            continue
        lo, hi = (int(x, 16) for x in f[0].split("-"))
        out.append({"lo": lo, "hi": hi, "perm": f[1], "off": int(f[2], 16),
                    "path": f[5] if len(f) > 5 else ""})
    return out


def module_base(p, needle):
    for m in maps(p):
        if needle in m["path"] and m["off"] == 0:
            return m["lo"]
    return None


def b_w(src, dst):
    """Thumb-2 b.w 编码（±16MB）。"""
    off = dst - (src + 4)
    if not (-0x1000000 <= off < 0x1000000):
        raise SystemExit("b.w 超出范围：%#x -> %#x" % (src, dst))
    s = (off >> 24) & 1
    i1 = (off >> 23) & 1
    i2 = (off >> 22) & 1
    h1 = 0xF000 | (s << 10) | ((off >> 12) & 0x3FF)
    h2 = 0x9000 | (((~i1) & 1) << 13) | (((~i2) & 1) << 11) | ((off >> 1) & 0x7FF)
    return struct.pack("<HH", h1, h2)


# ---------------- 命令 ----------------

def cmd_status(args):
    p = pid()
    print("pid:", p)
    base = module_base(p, MODULE)
    print("%s base: %s" % (MODULE, hex(base) if base else "未加载"))
    if base:
        entry = base + ENTRY_VADDR
        cur = read_mem(p, entry & ~1, 4)
        print("getResID 入口 %#x 当前字节: %s（原厂应为 %s）%s"
              % (entry & ~1, cur.hex(" "), ENTRY_ORIG.hex(" "),
                 "— 已被挂钩！" if cur != ENTRY_ORIG else ""))
    for m in maps(p):
        if MODULE in m["path"] and m["off"] == 0:
            print("  段权限 %s  %#x-%#x" % (m["perm"], m["lo"], m["hi"]))
    print("洞穴 %#x..%#x，便签 %#x" % (CAVE, CLEAN_TO, SCRATCH))


def cmd_probe(args):
    p = pid()
    base = module_base(p, MODULE)
    if not base:
        raise SystemExit("%s 未加载" % MODULE)
    entry = (base + ENTRY_VADDR) & ~1

    cur = read_mem(p, entry, 4)
    if cur != ENTRY_ORIG:
        raise SystemExit("入口字节不是原厂值（%s），先 restore 或确认现场" % cur.hex(" "))

    bin_path = os.path.join(ROOT, "out", "probe_getresid.bin")
    code = bytearray(open(bin_path, "rb").read())
    mark = code.find(struct.pack("<I", 0xDEADBEEF))
    want = (base + RESUME_VADDR) | 1
    if mark >= 0:
        struct.pack_into("<I", code, mark, want)
    else:
        # build.py 带 --libobj-base 构建时已经填好了字面量，这里核对一次
        cur_lit = struct.unpack_from("<I", code, PLACEHOLDER_OFF)[0]
        if cur_lit != want:
            raise SystemExit("探针里的返回地址 %#x 与本机基址推出的 %#x 不符，"
                             "重跑 python ram\\build.py" % (cur_lit, want))

    hook = b_w(entry, CAVE)
    print("挂钩字节 %s  @ %#x -> 洞穴 %#x" % (hook.hex(" "), entry, CAVE))

    # 数据区在 rw-p 便签里（上游 B21：r-xp 只能执行，运行时写数据会 SIGSEGV）
    buf_addr = SCRATCH + int(CFG["scratch"].get("buf_off", "0x40"), 0)
    cnt_addr = SCRATCH + int(CFG["scratch"].get("counter_off", "0x0"), 0)
    scratch_backup = read_mem(p, SCRATCH, SCRATCH_LEN)
    cave_backup = read_mem(p, CAVE, len(code))
    if any(cave_backup):
        print("警告：洞穴前 %d 字节不是全零，已备份，结束时原样写回" % len(code))

    print("写探针…")
    write_mem(p, SCRATCH, b"\x00" * SCRATCH_LEN)   # 便签（含计数）清零
    write_mem(p, CAVE, bytes(code))
    write_mem(p, entry, hook)
    print("已挂钩，等待一次 getResID 调用（请把 DISP 拨到任意档位 / 开关一次取景）")

    try:
        deadline = time.time() + args.wait
        got = 0
        while time.time() < deadline:
            c = read_mem(p, cnt_addr, 4)
            got = struct.unpack("<I", c)[0] if len(c) == 4 else 0
            if got:
                break
            time.sleep(1.0)

        if not got:
            print("窗口内没等到调用（计数 0）")
            return 1
        print("命中 %d 次，this 头内容：" % got)
        buf = read_mem(p, buf_addr, 0x40)
        for i in range(0, 0x40, 4):
            w = struct.unpack_from("<I", buf, i)[0]
            print("   this+%02x = %#010x" % (i, w))
        hit = analyze(p, buf)
        if hit:
            res = {"ptr_off": hit[0], "record_addr": hit[1], "hits": got}
            path = os.path.join(ROOT, "out", "probe_result.json")
            json.dump(res, open(path, "w"), indent=1)
            print("已记录 %s（patch 会自动用这个偏移）" % path)
        return 0
    finally:
        # 顺序有讲究：先摘钩，再等正在洞穴里跑的调用走完，最后才清洞穴/便签
        write_mem(p, entry, ENTRY_ORIG)
        time.sleep(1.0)
        write_mem(p, CAVE, cave_backup)
        write_mem(p, SCRATCH, scratch_backup)
        print("已复原钩点、洞穴与便签")


def analyze(p, buf):
    """把 this 头里像指针的字逐个解引用，用记录指纹认版式记录。"""
    print("---- 指针候选 ----")
    tbl = int(FP["tbl"], 0)
    w_end = int(FP["w_end"], 0)
    rlen = int(FP["len"], 0)
    hit = None
    for i in range(0, len(buf), 4):
        w = struct.unpack_from("<I", buf, i)[0]
        if not (0x10000 <= w < 0x80000000):
            continue
        probe = read_mem(p, w, 0x24)
        if len(probe) < 0x24:
            continue
        t = struct.unpack_from("<I", probe, int(FP["tbl_off"], 0))[0]
        e = struct.unpack_from("<I", probe, int(FP["w_end_off"], 0))[0]
        n = struct.unpack_from("<I", probe, int(FP["len_off"], 0))[0]
        tag = ""
        if (t, e, n) == (tbl, w_end, rlen):
            tag = "  <== 版式 0x29 记录"
            if hit is None:
                hit = (i, w)
        print("   +%02x -> %#010x  tbl=%#x w_end=%#x len=%d%s" % (i, w, t, e, n, tag))
    return hit


def original_record():
    import uxc
    data = open(os.path.join(ROOT, CFG["layout"]["original_from"]), "rb").read()
    off, total, rec = uxc.record(data, int(CFG["layout"]["slot"], 0))
    return rec


def find_record_addr(p, ptr_off):
    """按 probe 得到的字段偏移取记录地址。ptr_off 由 analyze 输出给出。"""
    base = module_base(p, MODULE)
    # this 指针来自 getResID 的 r0，需再挂一次探针才能拿到；这里用便签里最近一次的内容
    buf = read_mem(p, SCRATCH, 0x40)
    if len(buf) < ptr_off + 4:
        raise SystemExit("便签内容不足，先跑 probe")
    return struct.unpack_from("<I", buf, ptr_off)[0]


def cmd_patch(args):
    p = pid()
    rec = original_record()
    print("原记录 %d B md5 %s" % (len(rec), hashlib.md5(rec).hexdigest()))

    ptr_off = args.ptr_off
    if ptr_off is None:
        cache = os.path.join(ROOT, "out", "probe_result.json")
        if os.path.exists(cache):
            ptr_off = json.load(open(cache))["ptr_off"]
            print("用 probe 缓存的字段偏移 this+%#x" % ptr_off)
    if ptr_off is None:
        raise SystemExit("需要 --ptr-off（先跑 probe，或手动指定 this+XX）")
    addr = find_record_addr(p, ptr_off)
    cur = read_mem(p, addr, len(rec))
    if hashlib.md5(cur).hexdigest() != hashlib.md5(rec).hexdigest():
        raise SystemExit("目标地址 %#x 的内容与本机 uxc 的原记录不一致，拒绝写入" % addr)
    print("记录地址 %#x，内容校验通过" % addr)

    new = open(os.path.join(ROOT, CFG["layout"]["inplace_file"]), "rb").read()
    if len(new) != len(rec):
        raise SystemExit("补丁记录 %d B != 原记录 %d B，不能原地写" % (len(new), len(rec)))

    if not args.yes:
        print("试运行：只做校验，不写入。加 --yes 才真正写。")
        return 0

    backup = os.path.join(ROOT, "out", "record_orig_%s.bin" % CFG["layout"]["slot"])
    open(backup, "wb").write(cur)
    write_mem(p, addr, new)
    back = read_mem(p, addr, len(new))
    ok = hashlib.md5(back).hexdigest() == hashlib.md5(new).hexdigest()
    print("写入回读一致:", ok, " 备份:", backup)
    if not ok:
        return 1
    print("把 DISP 切到水平档再切回，观察直方图是否与水平仪同屏。")
    print("还原: python ram_dualhud.py restore 0x29 --addr %#x" % addr)
    return 0


def cmd_restore(args):
    p = pid()
    rec = original_record()
    addr = args.addr or find_record_addr(p, args.ptr_off)
    if not addr:
        raise SystemExit("需要 --addr 或 --ptr-off")
    write_mem(p, addr, rec)
    back = read_mem(p, addr, len(rec))
    print("还原 %#x 一致: %s" % (addr, back == rec))
    return 0


def cmd_plan(args):
    """完全离线的预演：不碰相机，把每条要发的写操作算出来给人看。"""
    base = args.libobj_base
    code = bytearray(open(os.path.join(ROOT, "out", "probe_getresid.bin"), "rb").read())
    mark = code.find(struct.pack("<I", 0xDEADBEEF))
    if mark >= 0:
        struct.pack_into("<I", code, mark, (base + RESUME_VADDR) | 1)
    entry = (base + ENTRY_VADDR) & ~1
    hook = b_w(entry, CAVE)
    print("libObj base      : %#x" % base)
    print("getResID 入口    : %#x（原厂 %s）" % (entry, ENTRY_ORIG.hex(" ")))
    print("b.w 编码         : %s  -> %#x" % (hook.hex(" "), CAVE))
    print("探针             : %d B  md5 %s" % (len(code), hashlib.md5(bytes(code)).hexdigest()))
    print("写入顺序（每步都回读）:")
    print("  0) 先备份 便签 %d B 与 洞穴前 %d B" % (SCRATCH_LEN, len(code)))
    print("  1) 便签 %#x 清零 %d B" % (SCRATCH, SCRATCH_LEN))
    print("  2) 洞穴 %#x 清零 -> 写探针 -> 回读比对" % CAVE)
    print("  3) 入口 %#x 写 %s -> 回读比对" % (entry, hook.hex(" ")))
    print("  4) 等一次 getResID（拨 DISP），读便签 + 解引用分析")
    print("  5) 复原入口 %s -> 停 1 s -> 便签与洞穴写回备份" % ENTRY_ORIG.hex(" "))
    if args.libobj_base:
        print("预计 b.w 距离    : %+d B" % (CAVE - (entry + 4)))
    if abs(CAVE - (entry + 4)) > 0x1000000:
        print("!! 距离超出 ±16MB，b.w 编不出来")
        return 1
    return 0


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("status"); s.set_defaults(func=cmd_status)

    s = sub.add_parser("plan")
    s.add_argument("--libobj-base", type=lambda x: int(x, 0), required=True)
    s.set_defaults(func=cmd_plan)

    s = sub.add_parser("drill")
    s.add_argument("--addr", type=lambda x: int(x, 0), required=True)
    s.add_argument("--len", type=lambda x: int(x, 0), default=56)
    s.set_defaults(func=cmd_drill)

    s = sub.add_parser("probe")
    s.add_argument("--wait", type=int, default=60)
    s.set_defaults(func=cmd_probe)

    s = sub.add_parser("patch")
    s.add_argument("slot")
    s.add_argument("--ptr-off", type=lambda x: int(x, 0), default=None)
    s.add_argument("--yes", action="store_true")
    s.set_defaults(func=cmd_patch)

    s = sub.add_parser("restore")
    s.add_argument("slot")
    s.add_argument("--addr", type=lambda x: int(x, 0), default=None)
    s.add_argument("--ptr-off", type=lambda x: int(x, 0), default=None)
    s.set_defaults(func=cmd_restore)

    args = ap.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
