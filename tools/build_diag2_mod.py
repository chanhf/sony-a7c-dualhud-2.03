#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""DIAG2.mod —— 只读日志钩子 v2。

三个入口，只记不改：
  A) libObj+0x127CF4  GEN_Histogram::updateSprite(float,u16*)   12 B 跳板 + 重放
  B) libObj+0x144254  GEN_IconLevelBar::getLevel()              10 B 全替换，处理器自己算返回值
  C) libObj+0x1446B0  GEN_IconLevelBar::openLevelBar(u8)        10 B 跳板 + 重放

为什么 B 全替换：getLevel 只有 10 字节
  push{r7,lr} / add r7,sp,#0 / ldrsh r0,[r0,#0x17E] / pop{r7,pc}
处理器做完日志后自己做 `ldrsh r0,[r4,#0x17e]; pop; bx lr`，语义完全等价。

日志区 libObj+0x1480000：idx / total / 三个钩子计数 / 256×16B 条目 {id, this, arg, seq}
  id: 1=updateSprite 2=getLevel 3=openLevelBar

用法: python build_diag2_mod.py
"""
from __future__ import annotations

import hashlib
import struct
import sys
from pathlib import Path

FW = Path(r"D:\fw203\level_histo\a7c-dualhud\fw")
OUT = Path(r"D:\fw203\level_histo\a7c-dualhud\build\DIAG2.mod")
ADAPTER = Path(r"C:\Users\ccchf\WorkBuddy\2026-12-14-00-37-53\a7c-adapter")
sys.path.insert(0, str(ADAPTER))
import smod  # noqa: E402

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB  # noqa: E402

LIBOBJ_REF, LIBOBJ_END = 0x05D00000, 0x07190000
LOG = 0x1480000
MAGIC = 0x32474144          # 'DAG2'
WIDTH = 256

POOL = 0x280
JMP4 = bytes.fromhex("dff800f0")   # ldr.w pc, [pc, #0]
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)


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
        self.labels = {}

    @property
    def addr(self):
        return len(self.b)

    def ins(self, t):
        at = self.addr
        enc, _ = self.ks.asm(t, at)
        assert enc, "汇编失败: %s" % t
        self.b.extend(enc)
        return at

    def word(self, v):
        self.b.extend(struct.pack("<I", v))

    def label(self, n):
        self.labels[n] = self.addr

    def ldr(self, reg, slot):
        at = self.addr
        self.b.extend(b"\0\0\0\0")
        self.fix.append((at, reg, slot))
        return at

    def resolve(self):
        for at, reg, slot in self.fix:
            target = POOL + slot * 4
            base = (at + 4) & ~3
            imm = target - base
            assert 0 <= imm <= 0xFFF and imm % 4 == 0, "ldr 越界 @0x%X imm=0x%X" % (at, imm)
            rt = ["r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "sb",
                  "sl", "fp", "ip", "sp", "lr", "pc"].index(reg)
            self.b[at:at + 4] = struct.pack("<HH", 0xF8DF, (rt << 12) | imm)


def emit_log(a, hook_id, cnt_off):
    """公共日志片段：记录 {id, this(r4), arg(r5), seq}，r6=日志区。"""
    a.ins("push {r4, r5, r6, lr}")
    a.ins("mov r4, r0")
    a.ins("mov r5, r1")
    a.ldr("r6", 0)
    a.ins("ldr r3, [r6, #4]")
    a.ins("adds r3, #1")
    a.ins("str r3, [r6, #4]")
    a.ins("ldr r2, [r6, #%d]" % cnt_off)
    a.ins("adds r2, #1")
    a.ins("str r2, [r6, #%d]" % cnt_off)
    a.ins("ldr r2, [r6, #0]")
    a.ins("and r2, r2, #0xff")
    a.ins("lsls r2, r2, #4")
    a.ins("adds r2, #0x40")
    a.ins("add r2, r2, r6")
    a.ins("movs r1, #%d" % hook_id)
    a.ins("str r1, [r2, #0]")
    a.ins("str r4, [r2, #4]")
    a.ins("str r5, [r2, #8]")
    a.ins("str r3, [r2, #0xc]")
    a.ins("ldr r1, [r6, #0]")
    a.ins("adds r1, #1")
    a.ins("str r1, [r6, #0]")


def emit_tail_restore(a):
    a.ins("mov r0, r4")
    a.ins("mov r1, r5")
    a.ins("pop {r4, r5, r6, lr}")


def build_code(orig_a, orig_b, orig_c):
    pool = [
        (LIBOBJ_REF + LOG, 0, False),                     # S0 日志
        (LIBOBJ_REF + 0x127CF4 + 12, 0, True),            # S1 A 回跳
        (LIBOBJ_REF + 0x1446B0 + 10, 0, True),            # S2 C 回跳
        (MAGIC, None, False),                             # S3 magic
    ]
    a = Asm()

    # ---- A: updateSprite（12 B 重放）----
    a.label("ha")
    emit_log(a, 1, 0x08)
    emit_tail_restore(a)
    for w in struct.unpack("<3I", orig_a):
        a.word(w)
    a.ldr("r3", 1)
    a.ins("bx r3")
    assert a.addr <= 0x080, hex(a.addr)

    # ---- B: getLevel（10 B 全替换，自己返回值）----
    a.b.extend(b"\0" * (0x080 - a.addr))
    a.label("hb")
    a.ins("ldrsh r1, [r0, #0x17e]")     # 先取角度当 arg
    emit_log(a, 2, 0x0C)
    a.ins("ldrsh r0, [r4, #0x17e]")     # 原语义返回值
    a.ins("pop {r4, r5, r6, lr}")
    a.ins("bx lr")
    assert a.addr <= 0x100, hex(a.addr)

    # ---- C: openLevelBar（10 B 重放）----
    a.b.extend(b"\0" * (0x100 - a.addr))
    a.label("hc")
    emit_log(a, 3, 0x10)
    emit_tail_restore(a)
    a.b.extend(orig_c)
    a.ldr("r3", 2)
    a.ins("bx r3")
    assert a.addr <= 0x180, hex(a.addr)

    # ---- on() ----
    a.b.extend(b"\0" * (0x180 - a.addr))
    a.label("on")
    a.ins("push {r4, r5, lr}")
    a.ldr("r4", 0)
    a.ldr("r1", 3)
    a.ins("str r1, [r4, #0x30]")
    a.ins("movs r1, #0")
    for off in range(0, 0x18, 4):
        a.ins("str r1, [r4, #%d]" % off)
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
    specs = [
        ("H_A", 0x127CF4, 12, "updateSprite", True),
        ("H_B", 0x144254, 10, "getLevel", False),      # 全替换，不重放
        ("H_C", 0x1446B0, 10, "openLevelBar", True),
    ]
    origs = []
    for name, off, ln, desc, replay in specs:
        raw = lib[off:off + ln]
        print("[%s] libObj+0x%X %s 原厂 %s" % (name, off, desc, raw.hex()))
        for i in md.disasm(raw, off):
            print("      0x%06X %-10s %-8s %s" % (i.address, i.bytes.hex(), i.mnemonic, i.op_str))
            if replay:
                assert "pc" not in i.op_str, \
                    "%s: %s 是 PC 相关，不能重放" % (name, i.mnemonic)
        origs.append(raw)

    code, pool, asm_obj = build_code(*origs)

    hooks = []
    for (name, off, ln, desc, _rp), raw, lab in zip(specs, origs, ("ha", "hb", "hc")):
        entry = asm_obj.labels[lab] + 1
        template = JMP4 + struct.pack("<I", entry) + b"\x00\xbf" * ((ln - 8) // 2)
        assert len(template) == ln, (name, len(template), ln)
        target = LIBOBJ_REF + off
        ins = next(md.disasm(template[:4], target))
        imm = int(ins.op_str.split("#")[-1].rstrip("]"), 0)
        got = ((target + 4) & ~3) + imm
        assert got == target + 4, "%s 跳板落点 0x%X != 0x%X" % (name, got, target + 4)
        hooks.append(dict(name=name, target=target, patch=ln, fixup=4,
                          original=raw, entry=entry, template=template))
        print("[%s] target 0x%08X patch=%d fixup=4 entry=code+0x%X 落点 0x%X OK"
              % (name, target, ln, entry - 1, got))

    print("\n[池]")
    for i, (val, l, is_code) in enumerate(pool):
        print("  S%d code+0x%03X 0x%08X %s" % (i, POOL + i * 4, val | (1 if is_code else 0),
                                               "lib0" if l == 0 else "常量"))

    bad = 0
    for ins in md.disasm(code[:POOL], 0):
        if ins.mnemonic in ("ldr", "ldr.w") and "[pc," in ins.op_str:
            imm = int(ins.op_str.split("#")[-1].rstrip("]"), 0)
            tgt = ((ins.address + 4) & ~3) + imm
            if not (POOL <= tgt < POOL + len(pool) * 4):
                print("  [异常] ldr @0x%X -> 0x%X" % (ins.address, tgt))
                bad += 1
    assert bad == 0

    header = struct.pack("<III32s6I", smod.SMOD_MAGIC, 2, smod.FLAG_RELOC,
                         b"DIAG2 probe".ljust(32, b"\0"), len(code), fnv1a32(code),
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
    print("\n[生成] %s" % OUT)
    print("       %d B sha256 %s" % (len(blob), hashlib.sha256(blob).hexdigest()))
    print("       code %d B RLC1 %d B (%d relocs)" % (len(code), len(rlc), len(relocs)))
    info = smod.validate_payload(str(OUT), blob)
    print("[校验] smod OK name=%r code=%d hooks=%d" %
          (info["name"], info["code_size"], len(info["hooks"])))

    print("\n[反汇编 代码区]")
    for i in md.disasm(code[:POOL], 0):
        print("  0x%03X  %-10s %-8s %s" % (i.address, i.bytes.hex(), i.mnemonic, i.op_str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())