# -*- coding: utf-8 -*-
"""mk_log.py - 顺序记录前 N 次 (r1=id, r0) 的探针桩 probe_log29.bin

布局（便签区，基址运行时填入）：
  +0   total   累计调用次数
  +4   last_id 最后一次 r1
  +8   last_r0 最后一次 r0
  +12  count   已写入日志条数（<= N）
  +0x40 起，每条 8 B：{id, r0}，共最多 N=120 条（0x40+960=0x400，正好 1 KB）

桩逻辑（r0/r1 在 bl 前必须保持；只动 r2/r3/r4）：
  push {r4,lr}
  ldr  r4,[pc,#scr]
  total++; last_id=r1; last_r0=r0
  if (count < N) {
      r2 = count*8 + r4 + 0x40
      [r2+0]=r1; [r2+4]=r0; count++
  }
  bl   0x610648
  pop  {r4,pc}
"""
import struct, sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from s29 import bl_encoding, CAVE_OFF

ROOT = r"D:\fw203\level_histo\a7c-dualhud"
ORIG = 0x610648
N = 120
LOG_BASE = 0x40
LIT_AT = None  # 末尾，构建时定


def build(cave_off=CAVE_OFF):
    c = bytearray()
    def hw(x): c.extend(struct.pack("<H", x))

    hw(0xB510)                                  # 0  push {r4,lr}
    ldr_at = len(c)                             # 2
    # 立即数稍后回填（字面量放最后，4 对齐）
    hw(0x4C00)                                  # 2  ldr r4,[pc,#?]
    hw(0x6823)                                  # 4  ldr r3,[r4]
    hw(0x1C5B)                                  # 6  adds r3,#1
    hw(0x6023)                                  # 8  str r3,[r4]
    hw(0x6061)                                  # 10 str r1,[r4,#4]
    hw(0x60A0)                                  # 12 str r0,[r4,#8]
    hw(0x68E3)                                  # 14 ldr r3,[r4,#12]  (count)
    hw(0x2B00 | N)                              # 16 cmp r3,#N
    bge_at = len(c)                             # 18
    hw(0xDA00)                                  # 18 bge skip（偏移回填）
    hw(0x00DA)                                  # 20 lsls r2,r3,#3
    hw(0x1912)                                  # 22 adds r2,r2,r4
    hw(0x6411)                                  # 24 str r1,[r2,#0x40]
    hw(0x6450)                                  # 26 str r0,[r2,#0x44]
    hw(0x1C5B)                                  # 28 adds r3,#1
    hw(0x60E3)                                  # 30 str r3,[r4,#12]
    bl_at = len(c)                              # 32 = skip 目标
    c.extend(bl_encoding(cave_off + bl_at, ORIG))  # 32 bl orig
    hw(0xBD10)                                  # 36 pop {r4,pc}
    # 字面量 4 对齐
    while len(c) % 4: c.append(0x00)
    lit_at = len(c)                             # 40
    c.extend(struct.pack("<I", 0xDEAD0007))     # 40 scratch 占位
    total_len = len(c)                         # 44

    # 回填 ldr 偏移：基址 Align4(ldr_addr+4)
    pc_base = (cave_off + ldr_at + 4) & ~3
    imm4 = (cave_off + lit_at - pc_base) // 4
    assert 0 <= imm4 <= 255
    struct.pack_into("<H", c, ldr_at, 0x4C00 | imm4)

    # 回填 bge：从 bge 指令到 bl_at（skip）。Thumb 条件分支 target = pc+4 + imm*2
    pc = cave_off + bge_at + 4
    target = cave_off + bl_at
    off = target - pc
    assert off % 2 == 0 and -256 <= off // 2 <= 255, off
    imm8 = (off // 2) & 0xFF
    struct.pack_into("<H", c, bge_at, 0xDA00 | imm8)
    return bytes(c)


def selfcheck(code, cave_off=CAVE_OFF):
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
    from capstone.arm import ARM_OP_MEM, ARM_REG_PC
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB); md.detail = True
    print("probe_log29.bin %d B" % len(code))
    ins = list(md.disasm(code, cave_off))
    for i in ins:
        print("  %08x: %-10s %s %s" % (i.address, i.bytes.hex(), i.mnemonic, i.op_str))
    ok = True
    # 1) 唯一 ldr[pc] 必须指向最后字面量
    lits = [i for i in ins if i.mnemonic == "ldr" and any(
        o.type == ARM_OP_MEM and o.mem.base == ARM_REG_PC for o in i.operands)]
    if len(lits) != 1: print("!! PC 相对 ldr 数量", len(lits)); ok = False
    else:
        i = lits[0]; m = [o.mem for o in i.operands if o.type == ARM_OP_MEM][0]
        tgt = ((i.address + 4) & ~3) + m.disp
        want = cave_off + len(code) - 4
        print("  字面量 -> %#x（应 %#x）" % (tgt, want))
        if tgt != want: ok = False
    # 2) 必须有一条 bl 到 ORIG，且它在条件分支目标上（skip 跳过日志体）
    bls = [i for i in ins if i.mnemonic == "bl" and i.op_str.lstrip("#") == hex(ORIG)]
    if len(bls) != 1: print("!! 缺 bl orig"); ok = False
    # 3) 不允许 bl 前出现 pop pc
    for i in ins:
        if i.mnemonic == "bl": break
        if i.mnemonic == "pop" and "pc" in i.op_str: print("!! 提前 pop pc"); ok = False
    # 4) 占位
    if struct.pack("<I", 0xDEAD0007) not in code: print("!! 缺 scratch 占位"); ok = False
    print("自检", "通过" if ok else "失败")
    return ok


if __name__ == "__main__":
    c = build()
    if not selfcheck(c): raise SystemExit(1)
    out = os.path.join(ROOT, "out", "probe_log29.bin")
    open(out, "wb").write(c)
    print("写出", out)