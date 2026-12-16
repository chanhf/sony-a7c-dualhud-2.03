#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""DIAG3.mod —— 只读日志钩子 v3：直接挂在**构造函数内部**，回答"实例到底有没有被创建"。

三个落点（都避开了 PC 相关的字面量加载）：
  A) libObj+0x1442A0  GEN_IconLevelBar::C1 内部 8 B
        mov.w r3,#-1 / str.w r3,[r5,#0x15c]      this = r5
  B) libObj+0x127B7C  GEN_Histogram::C1 内部 8 B
        strh.w r5,[r4,#0x1f0] / strh.w r5,[r4,#0x1f2]   this = r4
  C) libObj+0x1446B0  GEN_IconLevelBar::openLevelBar 入口 10 B   this = r0, arg = r1

为什么挂在函数"内部"而不是入口：
  两个 C1 的 prologue 都是 `ldr rX,[pc,#imm]` + 后面的 `add rX,pc` 老式 PIC 手法，
  一旦把这几条搬到别的地址执行，算出来的地址就偏了。所以选 entry+0x1C 这类
  纯寄存器/立即数指令作为落点，原样重放即可。

日志区 libObj+0x1480000（与 DIAG/DIAG2 同址，但 magic='DAG3'）：
  +0x00 idx / +0x04 total / +0x08 A / +0x0C B / +0x10 C
  +0x30 magic / +0x40 起 256×16B 条目 {id, this, arg, seq}

用法: python build_diag3_mod.py
"""
from __future__ import annotations

import hashlib
import struct
import sys
from pathlib import Path

FW = Path(r"D:\fw203\level_histo\a7c-dualhud\fw")
OUT = Path(r"D:\fw203\level_histo\a7c-dualhud\build\DIAG3.mod")
ADAPTER = Path(r"C:\Users\ccchf\WorkBuddy\2026-12-14-00-37-53\a7c-adapter")
sys.path.insert(0, str(ADAPTER))
import smod  # noqa: E402

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB  # noqa: E402

LIBOBJ_REF, LIBOBJ_END = 0x05D00000, 0x07190000
LOG = 0x1480000
MAGIC = 0x33474144          # 'DAG3'
WIDTH = 256

POOL = 0x280
JMP4 = bytes.fromhex("dff800f0")   # ldr.w pc, [pc, #0]
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)

# (名字, 落点偏移, 长度, 日志id, 计数偏移, this 寄存器, 回跳偏移)
SPECS = [
    ("A_lvlbarC1",    0x1442A0,  8, 1, 0x08, "r5", 0x1442A8),
    ("B_histogramC1", 0x127B7C,  8, 2, 0x0C, "r4", 0x127B84),
    ("C_openLevelBar", 0x1446B0, 10, 3, 0x10, "r0", 0x1446BA),
]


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


def handler(a, hook_id, cnt_off, this_reg, cont_off, replay):
    a.ins("push {r0, r1, r2, r3, r4, r5, r6, lr}")
    a.ldr("r6", 0)                                  # r6 = 日志区
    a.ins("ldr ip, [r6, #4]")                       # total++
    a.ins("adds ip, #1")
    a.ins("str ip, [r6, #4]")
    a.ins("ldr r2, [r6, #%d]" % cnt_off)            # 该钩子计数++
    a.ins("adds r2, #1")
    a.ins("str r2, [r6, #%d]" % cnt_off)
    a.ins("ldr r2, [r6, #0]")                       # 条目指针 = 日志区+0x40+ (idx&0xff)*16
    a.ins("and r2, r2, #0xff")
    a.ins("lsls r2, r2, #4")
    a.ins("adds r2, #0x40")
    a.ins("add r2, r2, r6")
    a.ins("movs r3, #%d" % hook_id)
    a.ins("str r3, [r2, #0]")                       # id
    a.ins("str %s, [r2, #4]" % this_reg)            # this
    a.ins("str r1, [r2, #8]")                       # arg
    a.ins("str ip, [r2, #0xc]")                     # seq
    a.ins("ldr r3, [r6, #0]")                       # idx++
    a.ins("adds r3, #1")
    a.ins("str r3, [r6, #0]")
    a.ins("pop {r0, r1, r2, r3, r4, r5, r6, lr}")
    a.raw(replay)
    a.ldr("ip", 1 + SPECS_INDEX[cont_off])          # ip = 回跳地址（不走 r3，r3 可能有后续用途）
    a.ins("bx ip")


SPECS_INDEX = {s[6]: i for i, s in enumerate(SPECS)}


def build_code(origs):
    pool = [(LIBOBJ_REF + LOG, 0, False)]
    for name, off, ln, hid, cnt, reg, cont in SPECS:
        pool.append((LIBOBJ_REF + cont, 0, True))
    pool.append((MAGIC, None, False))

    a = Asm()
    for i, ((name, off, ln, hid, cnt, reg, cont), raw) in enumerate(zip(SPECS, origs)):
        a.align(i * 0x80)
        handler(a, hid, cnt, reg, cont, raw)
        assert a.addr <= (i + 1) * 0x80, (name, hex(a.addr))

    a.align(0x180)
    a.ins("push {r4, r5, lr}")
    a.ldr("r4", 0)
    a.ldr("r1", len(pool) - 1)
    a.ins("str r1, [r4, #0x30]")                    # magic
    a.ins("movs r1, #0")
    for off in range(0, 0x18, 4):
        a.ins("str r1, [r4, #%d]" % off)            # idx/total/三个计数清零（保留 magic）
    a.ins("movs r0, #3")
    a.ins("pop {r4, r5, pc}")
    assert a.addr <= POOL, hex(a.addr)
    a.resolve()

    code = bytearray(POOL + len(pool) * 4)
    code[:len(a.b)] = a.b
    for i, (val, lib, is_code) in enumerate(pool):
        struct.pack_into("<I", code, POOL + i * 4, val | (1 if is_code else 0))
    return bytes(code), pool, a


def main():
    lib = (FW / "libObj.so").read_bytes()
    origs = []
    for name, off, ln, hid, cnt, reg, cont in SPECS:
        raw = lib[off:off + ln]
        print("[%s] 0x%X %dB 原厂 %s" % (name, off, ln, raw.hex()))
        for ins in md.disasm(raw, off):
            assert "[pc," not in ins.op_str, "%s: %s 是 PC 相关" % (name, ins.mnemonic)
            print("      0x%06X %-12s %-9s %s" % (ins.address, ins.bytes.hex(),
                                                  ins.mnemonic, ins.op_str))
        origs.append(raw)

    code, pool, obj = build_code(origs)

    hooks = []
    for (name, off, ln, hid, cnt, reg, cont), raw in zip(SPECS, origs):
        target = LIBOBJ_REF + off
        entry = 0x80 * SPECS.index((name, off, ln, hid, cnt, reg, cont)) + 1
        tmpl = JMP4 + struct.pack("<I", entry) + b"\x00\xbf" * ((ln - 8) // 2)
        assert len(tmpl) == ln
        ins = next(md.disasm(tmpl[:4], target))
        imm = int(ins.op_str.split("#")[-1].rstrip("]"), 0)
        assert ((target + 4) & ~3) + imm == target + 4
        hooks.append(dict(name=name, target=target, patch=ln, fixup=4,
                          original=raw, entry=entry, template=tmpl))
        print("[%s] target 0x%08X patch=%d entry=code+0x%X 回跳 0x%08X"
              % (name, target, ln, entry - 1, LIBOBJ_REF + cont))

    bad = 0
    for ins in md.disasm(code[:POOL], 0):
        if "[pc," in ins.op_str:
            imm = int(ins.op_str.split("#")[-1].rstrip("]"), 0)
            tgt = ((ins.address + 4) & ~3) + imm
            if not (POOL <= tgt < POOL + len(pool) * 4):
                print("  [异常] ldr @0x%X -> 0x%X" % (ins.address, tgt)); bad += 1
    assert bad == 0

    header = struct.pack("<III32s6I", smod.SMOD_MAGIC, 2, smod.FLAG_RELOC,
                         b"DIAG3 probe".ljust(32, b"\0"), len(code), fnv1a32(code),
                         0, 0x181, 0x181, len(hooks))
    hook_blob = b"".join(
        struct.pack("<IBB2s16s16s", h["target"], h["patch"], h["fixup"], b"\0\0",
                    h["original"].ljust(16, b"\0"), h["template"].ljust(16, b"\0"))
        for h in hooks)
    relocs = [(POOL + i * 4, l) for i, (v, l, c) in enumerate(pool) if l is not None]
    rlc = bytearray(struct.pack("<IHH", smod.RELOC_MAGIC, 1, len(relocs)))
    rlc += struct.pack("<II24s", LIBOBJ_REF, LIBOBJ_END, b"libObj.so".ljust(24, b"\0"))
    for off, l in relocs:
        rlc += struct.pack("<I", (l << 24) | off)
    rlc += struct.pack("<I", fnv1a32(bytes(rlc)))

    blob = header + hook_blob + code + bytes(rlc)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_bytes(blob)
    print("\n[生成] %s  %d B  sha256 %s" % (OUT, len(blob), hashlib.sha256(blob).hexdigest()))
    print("       code %d B  RLC1 %d B (%d relocs)" % (len(code), len(rlc), len(relocs)))
    info = smod.validate_payload(str(OUT), blob)
    print("[校验] smod OK name=%r code=%d hooks=%d"
          % (info["name"], info["code_size"], len(info["hooks"])))
    print("\n[反汇编]")
    for ins in md.disasm(code[:POOL], 0):
        print("  0x%03X  %-12s %-9s %s" % (ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())