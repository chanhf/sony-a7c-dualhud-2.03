#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""DIAG12.mod —— DIAG8 + 第 6 个钩子：PAS_WaterLeveling 的完整 dtor（vu2 0x844EE8）。

目的：第 2 页换元素后对象只活了 ~8 个 setAngle 周期就被销毁（DIAG7 实测）。
这个钩子记「谁调了 deleting dtor」：条目 arg = LR（调用者返回地址）。

  vu2 0x844F78: push {r3,r4,r7,lr}; mov r4,r0; add r7,sp,#0; bl 0x844EE8(完整dtor);
                mov r0,r4; pop {r3,r4,r7,pc}
  —— 原函数体内有 PC 相对的 bl，不能原样搬运；handler 里重写为：
       push {r3,r4,r7,lr}; mov r4,r0; add r7,sp,#0; ldr ip,=0x844EE9; blx ip;
       mov r0,r4; pop {r3,r4,r7,pc}   （直接返回调用者）

日志 magic 'DAG8' = 0x38474144，5 个计数 +0x08..+0x18。
用法: python build_diag8_mod.py
"""
from __future__ import annotations

import hashlib
import struct
import sys
from pathlib import Path

FW = Path(r"D:\fw203\level_histo\a7c-dualhud\fw")
OUT = Path(r"D:\fw203\level_histo\a7c-dualhud\build\DIAG12.mod")
ADAPTER = Path(r"C:\Users\ccchf\WorkBuddy\2026-12-14-00-37-53\a7c-adapter")
sys.path.insert(0, str(ADAPTER))
import smod  # noqa: E402

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB  # noqa: E402

LIB_RANGES = [("libObj.so", 0x05D00000, 0x07190000),
              ("viewUnified2.so", 0x155E6000, 0x16385000)]
REF = {n: lo for n, lo, _ in LIB_RANGES}
LOG = 0x1480000
MAGIC = 0x3231574D   # 'MW12' = DIAG12
WIDTH = 256

HANDLER_STRIDE = 0x60
POOL = 0x380
JMP4 = bytes.fromhex("dff800f0")
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)

SPECS = [
    ("WL_cast",     "viewUnified2.so", 0x844C30, 8, 1, 0x08, 0x844C3A, "cast",     "none"),
    ("WL_setAngle", "viewUnified2.so", 0x8450A8, 8, 2, 0x0C, 0x8450B0, "replay",   "r2lr"),
    ("feeder",      "viewUnified2.so", 0x280F08, 8, 3, 0x10, 0x280F10, "replay",   "lr"),
    ("wrap",        "viewUnified2.so", 0x244C74, 8, 4, 0x14, 0x244C7C, "wrap",     "xy"),
    ("WL_dtor",     "viewUnified2.so", 0x844F78, 8, 5, 0x18, 0x844F86, "del_dtor", "lr"),
    ("WL_dtor_full","viewUnified2.so", 0x844EE8, 8, 6, 0x1C, 0x844EF0, "dtor_full","lr2"),
    ("MW_del",      "libObj.so",      0x5EA910, 8, 7, 0x20, 0x5EA916, "replay6",  "lr"),
    ("MW_dtor",     "libObj.so",      0x5EA8DC, 8, 8, 0x24, 0x5EA8E4, "mw_dtor",  "lr2"),
]
CONST_CAST_R4 = 0xB84244
CONST_WIDGET_ID = 0xEDED9606
DTOR_FULL = 0x844EE8
DTOR_LIT = 0x33F348          # 0x844F70 处的字面量（原码 add r3,pc 后 = GOT 基址 0xB84244）
N = len(SPECS)              # 5
CAST_SLOT = N + 1           # 6
MAGIC_SLOT = N + 2          # 7
WID_SLOT = N + 3            # 8
DTOR_SLOT = N + 4           # 10
LIT_SLOT = N + 5
LIT2_SLOT = N + 6          # 8 handler 用：0x5EA8E0 处的字面量 0x00DE849E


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
    a.ldr("r6", 0)
    a.ins("ldr ip, [r6, #4]")
    a.ins("adds ip, #1")
    a.ins("str ip, [r6, #4]")
    a.ins("ldr r2, [r6, #%d]" % cnt_off)
    a.ins("adds r2, #1")
    a.ins("str r2, [r6, #%d]" % cnt_off)
    a.ins("ldr r2, [r6, #0]")
    a.ins("and r2, r2, #0xff")
    a.ins("lsls r2, r2, #4")
    a.ins("adds r2, #0x40")
    a.ins("add r2, r2, r6")
    a.ins("movs r3, #%d" % hook_id)
    a.ins("str r3, [r2, #0]")
    a.ins("str r0, [r2, #4]")
    if mode == "r2lr":
        a.ins("ldr r3, [sp, #4]")
        a.ins("uxth r3, r3")
        a.ins("ldr ip, [sp, #8]")
        a.ins("uxth ip, ip")
        a.ins("orr r3, r3, ip, lsl #16")
        a.ins("str r3, [r2, #8]")
        a.ins("ldr r3, [sp, #28]")
        a.ins("str r3, [r2, #0xc]")
    elif mode == "lr":
        a.ins("ldr r3, [sp, #28]")
        a.ins("str r3, [r2, #8]")
        a.ins("ldr r3, [sp, #4]")
        a.ins("str r3, [r2, #0xc]")
    elif mode == "lr2":
        # arg = LR（=thunk 内 blx 的返回 0x5E807F）；seq = thunk 调用者的返回地址（[sp+36]）
        a.ins("ldr r3, [sp, #28]")
        a.ins("str r3, [r2, #8]")
        a.ins("ldr r3, [sp, #36]")
        a.ins("str r3, [r2, #0xc]")
    elif mode == "xy":
        a.ins("ldr r3, [sp, #4]")
        a.ins("str r3, [r2, #8]")
        a.ins("ldr r3, [sp, #28]")
        a.ins("str r3, [r2, #0xc]")
    else:
        a.ins("str r1, [r2, #8]")
        a.ins("str ip, [r2, #0xc]")
    a.ins("ldr r3, [r6, #0]")
    a.ins("adds r3, #1")
    a.ins("str r3, [r6, #0]")


def handler(a, hook_id, cnt_off, cont_slot, kind, mode, replay):
    a.ins("push {r0, r1, r2, r3, r4, r5, r6, lr}")
    log_part(a, hook_id, cnt_off, mode)
    a.ins("pop {r0, r1, r2, r3, r4, r5, r6, lr}")
    if kind == "replay6":
        a.raw(replay[:6])
    elif kind == "replay":
        a.raw(replay)
    elif kind == "wrap":
        a.ins("push {r4, r5, r7, lr}")
        a.ins("mov r5, r0")
        a.ins("add r7, sp, #0")
        a.ldr("r0", WID_SLOT)
    elif kind == "dtor_full":
        # 完整 dtor 前 3 条：push；add.w r6,r0,#0xa40；ldr r3,[pc,#0x80]（字面量 0x33F348，用池常量等价）
        a.ins("push {r3, r4, r5, r6, r7, lr}")
        a.ins("add.w r6, r0, #0xa40")
        a.ldr("r3", LIT_SLOT)
    elif kind == "mw_dtor":
        # 原 0x5EA8DC 前 4 条：push {r3,r4,r7,lr}; mov r4,r0; ldr r3,[pc,#0x24](=0xde849e); add r7,sp,#0
        a.ins("push {r3, r4, r7, lr}")
        a.ins("mov r4, r0")
        a.ins("add r7, sp, #0")
        a.ldr("r3", LIT2_SLOT)
    elif kind == "del_dtor":
        # 整个 deleting dtor 在这里做完，直接 pop pc 回调用者
        a.ins("push {r3, r4, r7, lr}")
        a.ins("mov r4, r0")
        a.ins("add r7, sp, #0")
        a.ldr("ip", DTOR_SLOT)
        a.ins("blx ip")
        a.ins("mov r0, r4")
        a.ins("pop {r3, r4, r7, pc}")
        return
    else:
        a.ins("push {r4, r5, r7, lr}")
        a.ins("mov r5, r0")
        a.ldr("r4", CAST_SLOT)
        a.ins("add r7, sp, #0")
    a.ldr("ip", cont_slot)
    a.ins("bx ip")


def build_code(origs):
    pool = [(REF["libObj.so"] + LOG, "libObj.so", False)]
    for sp in SPECS:
        name, lib, off, ln, hid, cnt, cont, kind, mode = sp
        pool.append((REF[lib] + cont, lib, True))
    pool.append((REF["viewUnified2.so"] + CONST_CAST_R4, "viewUnified2.so", False))
    pool.append((MAGIC, None, False))
    pool.append((CONST_WIDGET_ID, None, False))
    pool.append((REF["viewUnified2.so"] + DTOR_FULL, "viewUnified2.so", True))
    pool.append((DTOR_LIT, None, False))
    pool.append((0x00DE849E, None, False))
    assert len(pool) == N + 7, len(pool)

    a = Asm()
    for i, (sp, raw) in enumerate(zip(SPECS, origs)):
        name, lib, off, ln, hid, cnt, cont, kind, mode = sp
        a.align(i * HANDLER_STRIDE)
        handler(a, hid, cnt, 1 + i, kind, mode, raw)
        assert a.addr <= (i + 1) * HANDLER_STRIDE, (name, hex(a.addr))

    on_off = N * HANDLER_STRIDE
    a.align(on_off)
    a.ins("push {r4, r5, lr}")
    a.ldr("r4", 0)
    a.ldr("r1", MAGIC_SLOT)
    a.ins("str r1, [r4, #0x30]")
    a.ins("movs r1, #0")
    for off in range(0, 0x30, 4):
        a.ins("str r1, [r4, #%d]" % off)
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
            if kind == "replay6":
                assert name == "MW_del"
        if kind == "wrap":
            assert ins_list[0].mnemonic == "push" and ins_list[0].op_str == "{r4, r5, r7, lr}"
            assert ins_list[1].mnemonic == "mov" and ins_list[1].op_str == "r5, r0"
            assert ins_list[2].mnemonic == "add" and ins_list[2].op_str == "r7, sp, #0"
            assert ins_list[3].mnemonic == "ldr" and ins_list[3].op_str == "r0, [pc, #0x1c]"
            lit_at = ((ins_list[3].address + 4) & ~3) + 0x1c
            lit = struct.unpack_from("<I", fw[lib], lit_at)[0]
            assert lit == CONST_WIDGET_ID, hex(lit)
        if kind == "dtor_full":
            assert ins_list[0].mnemonic == "push" and ins_list[0].op_str == "{r3, r4, r5, r6, r7, lr}"
            assert ins_list[1].mnemonic == "add.w" and ins_list[1].op_str == "r6, r0, #0xa40"
            assert ins_list[2].mnemonic == "ldr" and ins_list[2].op_str == "r3, [pc, #0x80]"
            lit_at = ((ins_list[2].address + 4) & ~3) + 0x80
            lit = struct.unpack_from("<I", fw[lib], lit_at)[0]
            assert lit == DTOR_LIT, hex(lit)
        if kind == "del_dtor":
            assert ins_list[0].mnemonic == "push" and ins_list[0].op_str == "{r3, r4, r7, lr}"
            assert ins_list[1].mnemonic == "mov" and ins_list[1].op_str == "r4, r0"
            assert ins_list[2].mnemonic == "add" and ins_list[2].op_str == "r7, sp, #0"
            ins4 = next(md.disasm(fw[lib][off + 6:off + 10], off + 6))
            assert ins4.mnemonic == "bl" and ins4.op_str == "#0x844ee8", ins4.op_str
            # 原函数尾部也核对一下（mov r0,r4; pop {r3,r4,r7,pc}）
            tail = fw[lib][off + 0xA:off + 0xE]
            assert tail == bytes.fromhex("204698bd"), tail.hex()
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
        print("[%s] target 0x%08X patch=%d entry=code+0x%X" % (name, target, ln, entry - 1))

    bad = 0
    for ins in md.disasm(code[:POOL], 0):
        if "[pc," in ins.op_str:
            imm = int(ins.op_str.split("#")[-1].rstrip("]"), 0)
            tgt = ((ins.address + 4) & ~3) + imm
            if not (POOL <= tgt < POOL + len(pool) * 4):
                print("  [异常] ldr @0x%X -> 0x%X" % (ins.address, tgt)); bad += 1
    assert bad == 0

    header = struct.pack("<III32s6I", smod.SMOD_MAGIC, 2, smod.FLAG_RELOC,
                         b"DIAG8 probe".ljust(32, b"\0"), len(code), fnv1a32(code),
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