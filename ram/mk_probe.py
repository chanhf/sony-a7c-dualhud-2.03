# -*- coding: utf-8 -*-
"""mk_probe.py - 生成"忠实中继"探针桩 probe_pass29.bin（24 B）

教训（B94/B95）：Thumb 的 pop 里 bit8 是 PC 位，`pop {r0,r1,r2,pc}` 会**立刻返回**，
原函数不会被调用。严禁用 pop 恢复 lr；正确姿势是 push {r4,lr} ... bl 原函数 ... pop {r4,pc}。

语义（与 0x5E979A 原位 `bl 0x610648` 等价，只多记一笔）：
    push {r4,lr}
    ldr  r4, =便签          ; 4C03  ldr r4,[pc,#12]
    ldr  r3, [r4]           ; 计数
    adds r3, #1
    str  r3, [r4]
    str  r1, [r4, #4]       ; 记 id（第 2 参数）
    str  r0, [r4, #8]       ; 记 r0（栈缓冲指针）
    bl   0x610648           ; 原位函数，r0/r1 原样
    pop  {r4,pc}            ; 返回调用者，r0 = 原函数返回值

r4 是 callee-saved 且调用者在 0x5E9786 用了 r4，所以必须保。
r0/r1 在日志阶段没被碰；r2/r3/r12 由 bl 天然允许破坏（原位就是一条 bl）。
"""
import struct, sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from s29 import bl_encoding, CAVE_OFF

ROOT = r"D:\fw203\level_histo\a7c-dualhud"
LIT_AT = 20          # 便签字面量偏移（4 对齐）
ORIG = 0x610648      # 原位 bl 的目标

EXPECT = [
    ("push", "{r4, lr}"),
    ("ldr", "r4, [pc, #0x10]"),
    ("ldr", "r3, [r4]"),
    ("adds", "r3, r3, #1"),
    ("str", "r3, [r4]"),
    ("str", "r1, [r4, #4]"),
    ("str", "r0, [r4, #8]"),
    ("bl", "#0x610648"),
    ("pop", "{r4, pc}"),
]


def build(cave_off=CAVE_OFF):
    code = bytearray()
    code += bytes.fromhex("10b5")          # push {r4,lr}
    # Thumb ldr 字面量：基址 = Align4(本指令地址+4)。本指令在偏移 2 -> Align4(6)=4。
    ldr_at = len(code)
    pc_base = (cave_off + ldr_at + 4) & ~3
    imm = (cave_off + LIT_AT - pc_base) // 4
    assert imm >= 0 and imm <= 255 and pc_base + imm * 4 == cave_off + LIT_AT, imm
    code += struct.pack("<H", 0x4C00 | imm)  # ldr r4,[pc,#imm]
    code += bytes.fromhex("2368")          # ldr r3,[r4]
    code += bytes.fromhex("5b1c")          # adds r3,#1
    code += bytes.fromhex("2360")          # str r3,[r4]
    code += bytes.fromhex("6160")          # str r1,[r4,#4]
    code += bytes.fromhex("a060")          # str r0,[r4,#8]
    assert len(code) == 14, len(code)
    site = cave_off + len(code)
    code += bl_encoding(site, ORIG)        # bl 0x610648
    code += bytes.fromhex("10bd")          # pop {r4,pc}
    assert len(code) == LIT_AT, len(code)
    code += struct.pack("<I", 0xDEAD0007)  # 便签占位
    return bytes(code)


def selfcheck(code, cave_off=CAVE_OFF):
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
    from capstone.arm import ARM_OP_MEM, ARM_REG_PC
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    md.detail = True
    print("probe_pass29.bin  %d B" % len(code))
    got = []
    for i in md.disasm(code, cave_off):
        print("  %08x: %-8s %s %s" % (i.address, i.bytes.hex(), i.mnemonic, i.op_str))
        got.append((i.mnemonic, i.op_str))
        # 解析所有 [pc,#imm] 字面量，目标必须落在桩内且是便签槽
        if i.mnemonic == "ldr":
            for op in i.operands:
                if op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC:
                    tgt = ((i.address + 4) & ~3) + op.mem.disp
                    print("      └ 字面量实际地址 %#x（便签应在 %#x）" % (tgt, cave_off + LIT_AT))
                    if tgt != cave_off + LIT_AT:
                        print("    !! ldr 没有指向便签字面量"); return False
    ok = True
    for n, (m, o) in enumerate(EXPECT):
        if n >= len(got) or got[n] != (m, o):
            print("    !! 第 %d 条不符：期望 %s %s，实际 %s" % (n, m, o, got[n] if n < len(got) else None))
            ok = False
    # 硬性检查：bl 之前不允许出现带 pc 的 pop（会提前返回）
    for n, (m, o) in enumerate(got[:len(EXPECT) - 2]):
        if m == "pop" and "pc" in o:
            print("    !! 第 %d 条 pop 带 pc，会提前返回" % n); ok = False
    print("  便签占位:", "有" if struct.pack("<I", 0xDEAD0007) in code else "缺失")
    return ok


if __name__ == "__main__":
    c = build()
    ok = selfcheck(c)
    out = os.path.join(ROOT, "out", "probe_pass29.bin")
    open(out, "wb").write(c)
    print("写出", out, "自检", "通过" if ok else "失败")
    raise SystemExit(0 if ok else 1)