"""E7：把"按 id 取记录"返回的句柄指针换成我们自己的缓冲区。

  stage --variant orig|dual   把记录内容写进缓冲区（orig = 原记录逐字节副本；dual = 合并版）
  install [--dry-run]         装桩（同一补丁点 0x5E979A）
  status                      看补丁点 / 计数 / 缓冲区属于哪个 variant
  restore                     还原补丁点、清洞穴与便签（不动缓冲区）

缓冲区：libObj + 0x1469000（本机 .bss 尾部 4 KB 零区，rw-p）
"""
import argparse
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import ram_dualhud as R  # noqa: E402

LO = "libObj.so"
CAVE_OFF = 0x011919D2
SITE_OFF = 0x5E979A
SITE_ORIG = bytes.fromhex("26f055ff")   # bl 0x610648
CAVE_JUMP = bytes.fromhex("a8f31ad9")   # bl 洞穴
SCRATCH_OFF = 0x1468000
SCRATCH_SIZE = 0x400
# 缓冲区默认位置可用环境变量覆盖：ZV_BUF_OFF=0x1192A00（.text 零区，稳定）或 0x1469000（旧：堆区）
BUF_OFF = int(os.environ.get("ZV_BUF_OFF", "0x1469000"), 16)
BUF_SIZE = 0x1000
UXC = os.path.join(R.ROOT, "fw", "viewStlrec.uxc")
REC_OFF, REC_END = 0x2E0C, 0x38F8        # 0x29 记录（含 4 字节前缀）到 0x2a 记录起点
DUAL = os.path.join(R.ROOT, "out", "dual_hud_slot29.bin")
PROBE = os.environ.get("ZV_PROBE", os.path.join(R.ROOT, "out", "probe_swap.bin"))
MARK_SCR = (0xDEAD0007).to_bytes(4, "little")
MARK_BUF = (0xDEAD000B).to_bytes(4, "little")


def ctx():
    pid = R.pid()
    if not pid:
        raise SystemExit("拿不到 pid")
    lo = R.module_base(pid, LO)
    if not lo:
        raise SystemExit("拿不到 libObj 基址")
    return pid, lo


FILES = {
    "orig": None,                                          # 直接从 uxc 切
    "merged0": os.path.join(R.ROOT, "out", "merged_tag0.bin"),
    "merged29": os.path.join(R.ROOT, "out", "merged_tag29.bin"),
    "from2a": os.path.join(R.ROOT, "out", "merged_from2a.bin"),
    "tagged2a": os.path.join(R.ROOT, "out", "slot2a_tagged.bin"),
    "as29": os.path.join(R.ROOT, "out", "slot2a_as29.bin"),
    "gauge": os.path.join(R.ROOT, "out", "slot2a_gauge.bin"),
    # 0x2a 侧：把 7 字节挂接条目从 0xE4F8642F 挪到 0x9133149F（等长）
    "swap7": os.path.join(R.ROOT, "out", "slot2a_swap7.bin"),
    # 0x2a 侧：master 0xD1073927 的元素 id 0x70B9EA19 -> 0x94C9CEA8（原地 4 字节）
    "elem": os.path.join(R.ROOT, "out", "slot2a_elem.bin"),
    # 0x29（水平仪页）侧的判别实验：只把 0x6C68345E 收成 0×0
    "lv0": os.path.join(R.ROOT, "out", "slot29_zero6c.bin"),
    # 纯净 0x29 记录（带 tag），用于"把水平仪页记录喂给第 2 页"的跨槽确认
    "orig29": os.path.join(R.ROOT, "out", "slot29_orig.bin"),
    # 0x29 侧镜像实验：master 0xD1073927 的元素 0x94C9CEA8 -> 0x70B9EA19（原地 4 字节）
    "hist29": os.path.join(R.ROOT, "out", "slot29_hist.bin"),
    # 双显第一步：0x2a 保持直方图母版，另把 0x99AD7B65 挂水平仪（原地 4 字节）
    "dual": os.path.join(R.ROOT, "out", "slot2a_dual.bin"),
    # 双显第二步：两个元素对调母版（活槽给水平仪）
    "dualswap": os.path.join(R.ROOT, "out", "slot2a_dual_swap.bin"),
    # 双显第三步：level 槽换成另一个 level 元素 0x4D3782C6
    "duallv2": os.path.join(R.ROOT, "out", "slot2a_dual_lv2.bin"),
    # 三元素同屏：直方图 + 水平仪主体 + 动态部分（借第三个母版 0x6C68345E）
    "dual3": os.path.join(R.ROOT, "out", "slot2a_dual3.bin"),
    # 上游形状：水平仪页(0x29)为底，把直方图加到空闲母版 0xD1083927
    "addhist": os.path.join(R.ROOT, "out", "slot29_addhist.bin"),
    # 排除尾部名单干扰项的重测：母版 0xD10C3927（名单内、w=0、跨页同元素）
    "addhist2": os.path.join(R.ROOT, "out", "slot29_addhist2.bin"),
    # 镜像实验 4：0x29 保持水平仪母版，另把空槽 0x99AD7B65 挂直方图（原地 4 字节）
    "hist4": os.path.join(R.ROOT, "out", "slot29_hist4.bin"),
    # E3：0x29 借「参与渲染」母版 0x6C68345E（+0x24=02800000）挂直方图（原地 4 字节）
    "e3": os.path.join(R.ROOT, "out", "slot29_e3.bin"),
}


def payload(variant):
    if FILES[variant] is None:
        return open(UXC, "rb").read()[REC_OFF:REC_END]
    return open(FILES[variant], "rb").read()


def build(scratch, buf):
    code = bytearray(open(PROBE, "rb").read())
    i = code.find(MARK_SCR)
    if i < 0 or code.count(MARK_SCR) != 1:
        raise SystemExit("便签占位异常")
    code[i:i + 4] = scratch.to_bytes(4, "little")
    i = code.find(MARK_BUF)
    if i < 0 or code.count(MARK_BUF) != 1:
        raise SystemExit("缓冲占位异常")
    code[i:i + 4] = buf.to_bytes(4, "little")
    return bytes(code)


def cmd_stage(args):
    pid, lo = ctx()
    buf = lo + BUF_OFF
    data = payload(args.variant)
    if len(data) > BUF_SIZE:
        raise SystemExit("payload %d B 超缓冲 %d B" % (len(data), BUF_SIZE))
    print("variant=%s  %d B -> 缓冲 %#x" % (args.variant, len(data), buf))
    print("payload 头 16 B: %s" % data[:16].hex())
    R.write_mem(pid, buf, data)
    back = R.read_mem(pid, buf, len(data))
    print("回读一致:", back == data)
    tail = R.read_mem(pid, buf + len(data), 16)
    print("尾部 16 B:", tail.hex())


def stub_tag():
    """读出桩里实际的比较常量（0x02008029 / 0x0200802A / 0x02008028）。"""
    d = open(PROBE, "rb").read()
    found = [t for t in (0x02008028, 0x02008029, 0x0200802A, 0x02008032)
             if struct.pack("<I", t) in d]
    if len(found) != 1:
        raise SystemExit("桩 %s 里找到 %d 个比较常量：%s" % (PROBE, len(found), found))
    return found[0]


def cmd_install(args):
    pid, lo = ctx()
    cave, site = lo + CAVE_OFF, lo + SITE_OFF
    scratch, buf = lo + SCRATCH_OFF, lo + BUF_OFF
    code = build(scratch, buf)
    print("pid=%d libObj=%#x 洞穴=%#x 便签=%#x 缓冲=%#x" % (pid, lo, cave, scratch, buf))
    # 桩与载荷必须对得上（B52 的教训）
    st = stub_tag()
    head = R.read_mem(pid, buf, 4)
    lt = struct.unpack("<I", head)[0] if len(head) == 4 else 0
    print("桩比较常量=%#010x  缓冲 tag=%#010x" % (st, lt))
    if (st & 0xFFFF) != (lt & 0xFFFF):
        if os.environ.get("ZV_ALLOW_TAG_MISMATCH") == "1":
            print("!! 跨槽实验：桩要 %#x，缓冲是 %#x（ZV_ALLOW_TAG_MISMATCH=1 放行）" % (st, lt))
        else:
            raise SystemExit("桩与载荷不匹配：桩要 %#x，缓冲是 %#x（检查 ZV_PROBE）" % (st, lt))
    cur = R.read_mem(pid, site, 4)
    if cur != SITE_ORIG:
        raise SystemExit("补丁点现值 %s != %s（E6 还挂着？先 restore）" % (cur.hex(), SITE_ORIG.hex()))
    print("补丁点校验通过")
    if R.read_mem(pid, cave, len(code)) != b"\x00" * len(code):
        raise SystemExit("洞穴非全零")
    print("洞穴 %d B 全零" % len(code))
    if R.read_mem(pid, scratch, SCRATCH_SIZE) != b"\x00" * SCRATCH_SIZE:
        raise SystemExit("便签非全零")
    print("便签全零")
    if args.dry_run:
        print("dry-run：未写入")
        return
    R.write_mem(pid, cave, code)
    if R.read_mem(pid, cave, len(code)) != code:
        raise SystemExit("桩回读不一致")
    print("桩写入并回读一致")
    R.write_mem(pid, site, CAVE_JUMP)
    if R.read_mem(pid, site, 4) != CAVE_JUMP:
        raise SystemExit("补丁点回读不一致")
    print("补丁点已改写 -> bl 洞穴")


def cmd_status(args):
    pid, lo = ctx()
    scratch, buf = lo + SCRATCH_OFF, lo + BUF_OFF
    site = R.read_mem(pid, lo + SITE_OFF, 4)
    print("补丁点 %s (%s)" % (site.hex(), "已挂钩" if site == CAVE_JUMP else "原样"))
    blk = R.read_mem(pid, scratch, 8)
    cnt, h = struct.unpack("<II", blk)
    print("换指针次数=%d  末次句柄=%#x" % (cnt, h))
    head = R.read_mem(pid, buf, 16)
    orig = payload("orig")[:16]
    m0 = payload("merged0")[:16]
    m29 = payload("merged29")[:16]
    m2a = payload("tagged2a")[:16]
    who = ("原记录副本" if head == orig else
           "合并版 tag=0" if head == m0 else
           "合并版 tag=0x7E008029" if head == m29 else
           "自洽 0x2a (tag=0x7E00802A)" if head == m2a else "未知")
    print("缓冲区头 16 B: %s  -> %s" % (head.hex(), who))


def cmd_restore(args):
    pid, lo = ctx()
    R.write_mem(pid, lo + SITE_OFF, SITE_ORIG)
    ok = R.read_mem(pid, lo + SITE_OFF, 4) == SITE_ORIG
    print("补丁点还原 %s" % ("OK" if ok else "失败"))
    n = len(open(PROBE, "rb").read())
    R.write_mem(pid, lo + CAVE_OFF, b"\x00" * n)
    print("洞穴清零 %s" % ("OK" if R.read_mem(pid, lo + CAVE_OFF, n) == b"\x00" * n else "失败"))
    R.write_mem(pid, lo + SCRATCH_OFF, b"\x00" * SCRATCH_SIZE)
    print("便签清零 %s" % ("OK" if R.read_mem(pid, lo + SCRATCH_OFF, 0x20) == b"\x00" * 0x20 else "失败"))


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("stage")
    s.add_argument("--variant", choices=["orig", "merged0", "merged29", "from2a", "tagged2a", "as29", "gauge", "lv0", "swap7", "elem", "orig29", "hist29", "dual", "dualswap", "duallv2", "dual3", "addhist", "addhist2", "hist4", "e3"],
                   required=True)
    s.set_defaults(f=cmd_stage)
    i = sub.add_parser("install")
    i.add_argument("--dry-run", action="store_true")
    i.set_defaults(f=cmd_install)
    sub.add_parser("status").set_defaults(f=cmd_status)
    sub.add_parser("restore").set_defaults(f=cmd_restore)
    args = ap.parse_args()
    args.f(args)


if __name__ == "__main__":
    main()


