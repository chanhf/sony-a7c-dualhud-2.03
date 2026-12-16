# -*- coding: utf-8 -*-
"""mk_snap.py - 仅对 id=0x02008029 在构造返回后快照输出对象的探针

便签布局：
  +0  total    所有调用计数
  +4  last_id
  +8  last_r0
  +16 flag     本次 bl 前是否命中 WANT（跨 bl 用内存保存）
  +20 hit_r0   命中时构造函数返回的 dst
  +24 w0       [r0+0]
  +28 w1       [r0+4]
  +32 w2       [r0+8]
  +36 w3       [r0+12]

只拷贝输出对象自身的字，不继续解引用。r4 为 callee-saved；
r0/r1 在 bl 前保持；bl 后 r0==dst（原函数原样返回第一参数）。
"""
import struct, sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from s29 import bl_encoding, CAVE_OFF

ROOT = r"D:\fw203\level_histo\a7c-dualhud"
ORIG = 0x610648
WANT = 0x02008029


def ldw(rt, rn, off):   # ldr rt,[rn,#off]  word immediate, off%4==0, <=124
    assert off % 4 == 0 and 0 <= off <= 124
    return 0x6800 | ((off // 4) << 6) | (rn << 3) | rt

def stw(rt, rn, off):   # str rt,[rn,#off]
    assert off % 4 == 0 and 0 <= off <= 124
    return 0x6000 | ((off // 4) << 6) | (rn << 3) | rt


def build(cave_off=CAVE_OFF):
    c = bytearray()
    def hw(x): c.extend(struct.pack("<H", x))
    def here(): return len(c)

    hw(0xB510)                    # push {r4,lr}
    ldr_scr = here(); hw(0x4C00)  # ldr r4,[pc,#?]
    hw(ldw(3, 4, 0));  hw(0x1C5B); hw(stw(3, 4, 0))   # total++
    hw(stw(1, 4, 4))             # last_id = r1
    hw(stw(0, 4, 8))             # last_r0 = r0
    ldr_want = here(); hw(0x4B00)  # ldr r3,[pc,#WANT]
    hw(0x4299)                   # cmp r1,r3
    bne_at = here(); hw(0xD100)  # bne zero
    hw(0x2301); hw(stw(3, 4, 16))   # flag=1
    b_at = here(); hw(0xE000)    # b call
    zero_at = here()
    hw(0x2300); hw(stw(3, 4, 16))   # flag=0
    call_at = here()
    c.extend(bl_encoding(cave_off + call_at, ORIG))
    hw(ldw(3, 4, 16))            # r3=flag
    hw(0x2B00)                   # cmp r3,#0
    beq_at = here(); hw(0xD000)  # beq out
    hw(stw(0, 4, 20))            # hit_r0 = r0
    for k in range(4):           # w{k} = [r0+4k]
        hw(ldw(2, 0, 4 * k))
        hw(stw(2, 4, 24 + 4 * k))
    out_at = here()
    hw(0xBD10)                   # pop {r4,pc}
    while len(c) % 4: c.append(0)
    scr_lit = here(); c.extend(struct.pack("<I", 0xDEAD0007))
    want_lit = here(); c.extend(struct.pack("<I", WANT))

    def pcbase(off): return (cave_off + off + 4) & ~3
    struct.pack_into("<H", c, ldr_scr, 0x4C00 | (((cave_off + scr_lit) - pcbase(ldr_scr)) // 4))
    struct.pack_into("<H", c, ldr_want, 0x4B00 | (((cave_off + want_lit) - pcbase(ldr_want)) // 4))

    def cond(at, target, op):
        off = cave_off + target - (cave_off + at + 4)
        assert off % 2 == 0 and -256 <= off // 2 <= 255
        struct.pack_into("<H", c, at, op | ((off // 2) & 0xFF))
    cond(bne_at, zero_at, 0xD100)
    cond(beq_at, out_at, 0xD000)
    off = cave_off + call_at - (cave_off + b_at + 4)
    assert off % 2 == 0 and -2048 <= off // 2 <= 2047
    struct.pack_into("<H", c, b_at, 0xE000 | ((off // 2) & 0x7FF))
    return bytes(c)


EXPECT = [
    ("push", "{r4, lr}"),
    ("ldr", None),  # r4 = scratch；立即数由字面量解析单独校验
    ("ldr", "r3, [r4]"),
    ("adds", "r3, r3, #1"),
    ("str", "r3, [r4]"),
    ("str", "r1, [r4, #4]"),
    ("str", "r0, [r4, #8]"),
    ("ldr", None),
    ("cmp", "r1, r3"),
    ("bne", None),
    ("movs", "r3, #1"),
    ("str", "r3, [r4, #0x10]"),
    ("b", None),
    ("movs", "r3, #0"),
    ("str", "r3, [r4, #0x10]"),
    ("bl", "#0x610648"),
    ("ldr", "r3, [r4, #0x10]"),
    ("cmp", "r3, #0"),
    ("beq", None),
    ("str", "r0, [r4, #0x14]"),
    ("ldr", "r2, [r0]"),
    ("str", "r2, [r4, #0x18]"),
    ("ldr", "r2, [r0, #4]"),
    ("str", "r2, [r4, #0x1c]"),
    ("ldr", "r2, [r0, #8]"),
    ("str", "r2, [r4, #0x20]"),
    ("ldr", "r2, [r0, #0xc]"),
    ("str", "r2, [r4, #0x24]"),
    ("pop", "{r4, pc}"),
]


def selfcheck(code, cave_off=CAVE_OFF):
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
    from capstone.arm import ARM_OP_MEM, ARM_REG_PC
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB); md.detail = True
    print("probe_snap29.bin %d B" % len(code))
    ins = list(md.disasm(code, cave_off))
    for i in ins:
        print("  %08x: %-10s %s %s" % (i.address, i.bytes.hex(), i.mnemonic, i.op_str))
    ok = True
    if len(ins) < len(EXPECT):
        print("!! 指令数 %d < 期望 %d" % (len(ins), len(EXPECT))); ok = False
    for n, (i, (m, o)) in enumerate(zip(ins, EXPECT)):
        if i.mnemonic != m or (o is not None and i.op_str != o):
            print("!! 第%d条: 实际 %s %s ; 期望 %s %s" % (n, i.mnemonic, i.op_str, m, o)); ok = False
    pc_ldrs = [i for i in ins if i.mnemonic == "ldr" and any(
        x.type == ARM_OP_MEM and x.mem.base == ARM_REG_PC for x in i.operands)]
    if len(pc_ldrs) == 2:
        tg = []
        for i in pc_ldrs:
            mm = [x.mem for x in i.operands if x.type == ARM_OP_MEM][0]
            tg.append(((i.address + 4) & ~3) + mm.disp)
        want = [cave_off + len(code) - 8, cave_off + len(code) - 4]
        print("  字面量:", [hex(x) for x in tg], "应", [hex(x) for x in want])
        if tg != want: ok = False
    else:
        print("!! PC ldr 数", len(pc_ldrs)); ok = False
    if struct.pack("<I", 0xDEAD0007) not in code: print("!! 缺占位"); ok = False
    print("自检", "通过" if ok else "失败")
    return ok


if __name__ == "__main__":
    c = build()
    if not selfcheck(c): raise SystemExit(1)
    out = os.path.join(ROOT, "out", "probe_snap29.bin")
    open(out, "wb").write(c)
    print("写出", out)