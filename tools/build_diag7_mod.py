#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""DIAG7.mod —— 只读日志钩子 v7：确认"喂角度"两条链在页 1/2/3 的活跃情况。

DIAG6 结论（M-28）：setAngle 的调用者是 vu2 0x244C74 包装：
   getWidget(0xEDED9606) -> Check_PAS_WaterLeveling -> vt[0x1B4] setAngle(x,y)
被 vu2 0x280F08（输入事件 -> 算 (x,y) -> bl 0x244C74）调用；0x280F08 有 4 个 BL 调用点：
   0x29CA0E / 0x2A5C3A / 0x2B6FE2 / 0x2B7942

本轮 4 个钩子（只读计数 + 记录, 不改行为）：
  1) vu2 0x844C30  PAS_WaterLeveling::cast         （存活锚点） this=r0
  2) vu2 0x8450A8  setAngle（vt+0x1B4）             word2=r1|r2<<16, word3=LR
  3) vu2 0x280F08  feeder(输入事件 -> (x,y)) 入口     this=view(r0), word2=LR(返回地址), word3=r1
  4) vu2 0x244C74  wrapper getWidget->cast->setAngle 入口
        8B 原厂 = push{r4,r5,r7,lr} / mov r5,r0 / add r7,sp,#0 / ldr r0,[pc,#0x1c](=0xEDED9606)
        —— 第 4 条 PC 相关，handler 里用 pool 常量 0xEDED9606 等价重放，回跳 0x244C7C
        this=x(r0), word2=y(r1), word3=LR

日志区 libObj+0x1480000（同址，magic='DAG7'）：
  +0x00 idx / +0x04 total / +0x08..0x14 四个计数 / +0x30 magic / +0x40 起 256×16B

用法: python build_diag7_mod.py
"""
from __future__ import annotations

import hashlib
import struct
import sys
from pathlib import Path

FW = Path(r"D:\fw203\level_histo\a7c-dualhud\fw")
OUT = Path(r"D:\fw203\level_histo\a7c-dualhud\build\DIAG7.mod")
ADAPTER = Path(r"C:\Users\ccchf\WorkBuddy\2026-12-14-00-37-53\a7c-adapter")
sys.path.insert(0, str(ADAPTER))
import smod  # noqa: E402

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB  # noqa: E402

LIB_RANGES = [("libObj.so", 0x05D00000, 0x07190000),
              ("viewUnified2.so", 0x155E6000, 0x16385000)]
REF = {n: lo for n, lo, _ in LIB_RANGES}
LOG = 0x1480000
MAGIC = 0x37474144          # 'DAG7'
WIDTH = 256

HANDLER_STRIDE = 0x80
POOL = 0x300
JMP4 = bytes.fromhex("dff800f0")   # ldr.w pc, [pc, #0]
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)

# (名字, 库, 落点, 长度, hid, 计数偏移, 回跳, 类型, 记录方式)
SPECS = [
    ("WL_cast",     "viewUnified2.so", 0x844C30, 8, 1, 0x08, 0x844C3A, "cast",   "none"),
    ("WL_setAngle", "viewUnified2.so", 0x8450A8, 8, 2, 0x0C, 0x8450B0, "replay", "r2lr"),
    ("feeder",      "viewUnified2.so", 0x280F08, 8, 3, 0x10, 0x280F10, "replay", "lr"),
    ("wrap",        "viewUnified2.so", 0x244C74, 8, 4, 0x14, 0x244C7C, "wrap",   "xy"),
]
CONST_CAST_R4 = 0xB84244
CONST_WIDGET_ID = 0xEDED9606   # vu2 0x244C98 字面量, getWidget 的实参


def fnv1a32(d):
    v = 0x811C9DC5
    for b in d:
        v = ((v ^ b) * 0x01000193) & 0xFFFFFFFF
    return v


class Asm:
    def __init__(self):
        from keystone import Ks, KS_ARCH_ARM, KS_MODE_THUMB
        self.ks = Ks(KS_ARCH_ARM, KS_MODE_THUMB)
        self.b = bytearray()
        self.fix = []

    @property
    def addr(self):
        return len(self.b)

    def ins(self, t):
        enc, _ = self.ks.asm(t, self.addr)
        assert enc, "汇编失败: %s" % t
        self.b.extend(enc)

    def raw(self, bs):
        self.b.extend(bs)

    def ldr(self, reg, slot):
        at = self.addr
        self.b.extend(b"\0\0\0\0")
        self.fix.append((at, reg, slot))

    def align(self, n):
        if len(self.b) < n:
            self.b.extend(b"\0" * (n - len(self.b)))

    def resolve(self):
        for at, reg, slot in self.fix:
            target = POOL + slot * 4
            base = (at + 4) & ~3
            imm = target - base
            assert 0 <= imm <= 0xFFF and imm % 4 == 0, "ldr 越界 @0x%X imm=0x%X" % (at, imm)
            rt = ["r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "sb",
                  "sl", "fp", "ip", "sp", "lr", "pc"].index(reg)
            self.b[at:at + 4] = struct.pack("<HH", 0xF8DF, (rt << 12) | imm)


def log_part(a, hook_id, cnt_off, mode):
    a.ldr("r6", 0)                                  # r6 = 日志区
    a.ins("ldr ip, [r6, #4]")                       # total++
    a.ins("adds ip, #1")
    a.ins("str ip, [r6, #4]")
    a.ins("ldr r2, [r6, #%d]" % cnt_off)            # 该钩子计数++
    a.ins("adds r2, #1")
    a.ins("str r2, [r6, #%d]" % cnt_off)
    a.ins("ldr r2, [r6, #0]")                       # 条目 = 日志区+0x40+(idx&0xff)*16
    a.ins("and r2, r2, #0xff")
    a.ins("lsls r2, r2, #4")
    a.ins("adds r2, #0x40")
    a.ins("add r2, r2, r6")
    a.ins("movs r3, #%d" % hook_id)
    a.ins("str r3, [r2, #0]")
    a.ins("str r0, [r2, #4]")                       # this
    # 压栈布局：[sp,#0]=r0,#4=r1,#8=r2,...,#28=lr
    if mode == "r2lr":
        a.ins("ldr r3, [sp, #4]")                   # r1
        a.ins("uxth r3, r3")
        a.ins("ldr ip, [sp, #8]")                   # r2
        a.ins("uxth ip, ip")
        a.ins("orr r3, r3, ip, lsl #16")
        a.ins("str r3, [r2, #8]")
        a.ins("ldr r3, [sp, #28]")                  # lr
        a.ins("str r3, [r2, #0xc]")
    elif mode == "lr":
        a.ins("ldr r3, [sp, #28]")                  # lr
        a.ins("str r3, [r2, #8]")
        a.ins("ldr r3, [sp, #4]")                   # r1
        a.ins("str r3, [r2, #0xc]")
    elif mode == "xy":
        a.ins("ldr r3, [sp, #4]")                   # r1 (y)
        a.ins("str r3, [r2, #8]")
        a.ins("ldr r3, [sp, #28]")                  # lr
        a.ins("str r3, [r2, #0xc]")
    else:
        a.ins("str r1, [r2, #8]")                   # arg
        a.ins("str ip, [r2, #0xc]")                 # seq
    a.ins("ldr r3, [r6, #0]")                       # idx++
    a.ins("adds r3, #1")
    a.ins("str r3, [r6, #0]")


def handler(a, hook_id, cnt_off, cont_slot, kind, mode, replay):
    a.ins("push {r0, r1, r2, r3, r4, r5, r6, lr}")
    log_part(a, hook_id, cnt_off, mode)
    a.ins("pop {r0, r1, r2, r3, r4, r5, r6, lr}")
    if kind == "replay":
        a.raw(replay)
    elif kind == "wrap":
        # 重放 0x244C74 前 3 条；第 4 条 ldr r0,[pc,#0x1c] 改为 pool 常量 0xEDED9606
        a.ins("push {r4, r5, r7, lr}")
        a.ins("mov r5, r0")
        a.ins("add r7, sp, #0")
        a.ldr("r0", 7)                              # pool[7] = 0xEDED9606 (lib=None)
    else:
        # 仿真 -O2 PIC prologue：push {r4,r5,r7,lr}; mov r5,r0; ldr r4,=vu2+0xB84244; add r7,sp,#0
        a.ins("push {r4, r5, r7, lr}")
        a.ins("mov r5, r0")
        a.ldr("r4", 1 + len(SPECS))                 # pool[5] = REF(vu2)+0xB84244 (RLC1 重定位)
        a.ins("add r7, sp, #0")
    a.ldr("ip", cont_slot)
    a.ins("bx ip")


def build_code(origs):
    # pool: 0=LOG, 1..4=cont, 5=const(cast GOT base), 6=MAGIC, 7=0xEDED9606
    pool = [(REF["libObj.so"] + LOG, "libObj.so", False)]
    for sp in SPECS:
        name, lib, off, ln, hid, cnt, cont, kind, mode = sp
        pool.append((REF[lib] + cont, lib, True))
    pool.append((REF["viewUnified2.so"] + CONST_CAST_R4, "viewUnified2.so", False))
    pool.append((MAGIC, None, False))
    pool.append((CONST_WIDGET_ID, None, False))
    assert len(pool) == 8

    a = Asm()
    for i, (sp, raw) in enumerate(zip(SPECS, origs)):
        name, lib, off, ln, hid, cnt, cont, kind, mode = sp
        a.align(i * HANDLER_STRIDE)
        handler(a, hid, cnt, 1 + i, kind, mode, raw)
        assert a.addr <= (i + 1) * HANDLER_STRIDE, (name, hex(a.addr))

    on_off = len(SPECS) * HANDLER_STRIDE   # 0x200
    a.align(on_off)
    a.ins("push {r4, r5, lr}")
    a.ldr("r4", 0)
    a.ldr("r1", 6)
    a.ins("str r1, [r4, #0x30]")                    # magic
    a.ins("movs r1, #0")
    for off in range(0, 0x30, 4):
        a.ins("str r1, [r4, #%d]" % off)            # 清零 0x00..0x2C
    a.ins("movs r0, #3")
    a.ins("pop {r4, r5, pc}")
    assert a.addr <= POOL, hex(a.addr)
    a.resolve()

    code = bytearray(POOL + len(pool) * 4)
    code[:len(a.b)] = a.b
    for i, (val, lib, is_code) in enumerate(pool):
        struct.pack_into("<I", code, POOL + i * 4, val | (1 if is_code else 0))
    return bytes(code), pool, a, on_off


def main():
    fw = {n: (FW / n).read_bytes() for n, _, _ in LIB_RANGES}
    origs = []
    for sp in SPECS:
        name, lib, off, ln, hid, cnt, cont, kind, mode = sp
        raw = fw[lib][off:off + ln]
        print("[%s] %s+0x%X %dB 原厂 %s" % (name, lib, off, ln, raw.hex()))
        ins_list = list(md.disasm(raw, off))
        for ins in ins_list:
            print("      0x%06X %-12s %-9s %s" % (ins.address, ins.bytes.hex(),
                                                  ins.mnemonic, ins.op_str))
            if kind == "replay":
                assert "[pc," not in ins.op_str, "%s: %s 是 PC 相关" % (name, ins.mnemonic)
        if kind == "wrap":
            # 严格校验原厂 8B 形状与字面量
            assert ins_list[0].mnemonic == "push" and ins_list[0].op_str == "{r4, r5, r7, lr}"
            assert ins_list[1].mnemonic == "mov" and ins_list[1].op_str == "r5, r0"
            assert ins_list[2].mnemonic == "add" and ins_list[2].op_str == "r7, sp, #0"
            assert ins_list[3].mnemonic == "ldr" and ins_list[3].op_str == "r0, [pc, #0x1c]"
            lit_at = ((ins_list[3].address + 4) & ~3) + 0x1c
            lit = struct.unpack_from("<I", fw[lib], lit_at)[0]
            assert lit == CONST_WIDGET_ID, hex(lit)
            print("      [wrap] ldr 字面量位置 0x%X 值 0x%08X == CONST_WIDGET_ID OK" % (lit_at, lit))
        origs.append(raw)

    code, pool, obj, on_off = build_code(origs)

    hooks = []
    for i, sp in enumerate(SPECS):
        name, lib, off, ln, hid, cnt, cont, kind, mode = sp
        target = REF[lib] + off
        entry = HANDLER_STRIDE * i + 1
        tmpl = JMP4 + struct.pack("<I", entry) + b"\x00\xbf" * ((ln - 8) // 2)
        assert len(tmpl) == ln
        ins = next(md.disasm(tmpl[:4], target))
        imm = int(ins.op_str.split("#")[-1].rstrip("]"), 0)
        assert ((target + 4) & ~3) + imm == target + 4
        hooks.append(dict(name=name, target=target, patch=ln, fixup=4,
                          original=origs[i], entry=entry, template=tmpl))
        print("[%s] target 0x%08X patch=%d entry=code+0x%X 回跳 0x%08X"
              % (name, target, ln, entry - 1, REF[lib] + cont))

    bad = 0
    for ins in md.disasm(code[:POOL], 0):
        if "[pc," in ins.op_str:
            imm = int(ins.op_str.split("#")[-1].rstrip("]"), 0)
            tgt = ((ins.address + 4) & ~3) + imm
            if not (POOL <= tgt < POOL + len(pool) * 4):
                print("  [异常] ldr @0x%X -> 0x%X" % (ins.address, tgt)); bad += 1
    assert bad == 0

    header = struct.pack("<III32s6I", smod.SMOD_MAGIC, 2, smod.FLAG_RELOC,
                         b"DIAG7 probe".ljust(32, b"\0"), len(code), fnv1a32(code),
                         0, on_off + 1, on_off + 1, len(hooks))
    hook_blob = b"".join(
        struct.pack("<IBB2s16s16s", h["target"], h["patch"], h["fixup"], b"\0\0",
                    h["original"].ljust(16, b"\0"), h["template"].ljust(16, b"\0"))
        for h in hooks)
    libs = [(lo, hi, n) for n, lo, hi in LIB_RANGES]
    libidx = {n: i for i, (n, _, _) in enumerate(LIB_RANGES)}
    relocs = [(POOL + i * 4, libidx[l]) for i, (v, l, c) in enumerate(pool) if l is not None]

    rlc = bytearray(struct.pack("<IHH", smod.RELOC_MAGIC, len(libs), len(relocs)))
    for lo, hi, n in libs:
        rlc += struct.pack("<II24s", lo, hi, n.encode().ljust(24, b"\0"))
    for off, l in relocs:
        rlc += struct.pack("<I", (l << 24) | off)
    rlc += struct.pack("<I", fnv1a32(bytes(rlc)))

    blob = header + hook_blob + code + bytes(rlc)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_bytes(blob)
    print("\n[生成] %s  %d B  sha256 %s" % (OUT, len(blob), hashlib.sha256(blob).hexdigest()))
    print("       code %d B  RLC1 %d B (%d relocs, %d libs)" % (len(code), len(rlc), len(relocs), len(libs)))
    info = smod.validate_payload(str(OUT), blob)
    print("[校验] smod OK name=%r code=%d hooks=%d"
          % (info["name"], info["code_size"], len(info["hooks"])))
    print("\n[反汇编]")
    for ins in md.disasm(code[:on_off], 0):
        print("  0x%03X  %-12s %-9s %s" % (ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())