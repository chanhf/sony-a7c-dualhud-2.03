#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""DIAG15.mod —— 在 DIAG13（5 钩）基础上加第 6 钩：观测 wrap 里 getWidget(0xEDED9606) 的返回。

wrap = viewUnified2 0x244C74:
  244C7A  ldr r0, [pc,#0x1c]   ; r0 = 0xEDED9606
  244C7C  mov r4, r1
  244C7E  blx #0x186864        ; CmnViewDisplayIfWrapper::getWidget(id) → r0 控件指针/NULL
  244C82  blx #0x185e88        ; cast（Check_PAS_WaterLeveling）→ r0 PAS_WaterLeveling*/NULL
  244C86  cbz r0, skip

注意 0x186864 / 0x185e88 都是 ARM 态 PLT 贴片（ARM 反汇编 = add ip,pc..; ldr pc,[ip,#..]!），
必须不带 Thumb 位（偶地址）用 blx ip 调（M-35 教训）。

钩 fid6 = viewUnified2 0x244C7C，10B（mov r4,r1 / blx 0x186864 / blx 0x185e88）→ 回 0x244C86。
handler 重放这 3 条，并在两次调用之间把结果记下来：
  log 条目只用「结果变化」时写（避免每帧刷爆 256 环）：
    {fid=6, this=widget 指针(getWidget 返回), arg=cast 返回, seq=调用计数}
日志头新增：+0x1C last_w, +0x20 last_c, +0x24 gw_calls, +0x2C fid6 计数（+0x30 magic 不变）。

用法: python build_DIAG15_mod.py
"""
from __future__ import annotations

import hashlib
import struct
import sys
from pathlib import Path

FW = Path(r"D:\fw203\level_histo\a7c-dualhud\fw")
OUT = Path(r"D:\fw203\level_histo\a7c-dualhud\build\DIAG15.mod")
ADAPTER = Path(r"C:\Users\ccchf\WorkBuddy\2026-12-14-00-37-53\a7c-adapter")
sys.path.insert(0, str(ADAPTER))
import smod  # noqa: E402

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_ARM  # noqa: E402

LIB_RANGES = [("libObj.so", 0x05D00000, 0x07190000),
              ("viewUnified2.so", 0x155E6000, 0x16385000)]
REF = {n: lo for n, lo, _ in LIB_RANGES}
LOG = 0x1480000
MAGIC = 0x58353144   # 'D15X' = DIAG15
WIDTH = 256

HANDLER_STRIDE = 0x80
POOL = 0x400
JMP4 = bytes.fromhex("dff800f0")
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
md_arm = Cs(CS_ARCH_ARM, CS_MODE_ARM)

# name, lib, off, patch_len, fid, cnt_off, cont, kind, mode
SPECS = [
    ("WL_setAngle",  "viewUnified2.so", 0x8450A8, 8,  1, 0x08, 0x8450B0, "replay",    "r2lr"),
    ("WL_dtor_full", "viewUnified2.so", 0x844EE8, 8,  2, 0x0C, 0x844EF0, "dtor_full", "lr2"),
    ("MW_dtor",      "libObj.so",       0x5EA8DC, 8,  3, 0x10, 0x5EA8E4, "mw_dtor",   "lr2"),
    ("BuildReq",     "libObj.so",       0x5E9794, 10, 4, 0x14, 0x5E979E, "build_req", "req"),
    ("BuildRes",     "libObj.so",       0x5E97C4, 10, 5, 0x18, 0x5E97CE, "build_res", "res"),
    ("GetWidget",    "viewUnified2.so", 0x244C7C, 10, 6, 0x2C, 0x244C86, "gw",        "gw"),
]
DTOR_LIT = 0x33F348
LIT2 = 0x00DE849E
FUNC_610648 = 0x610648
FUNC_108470 = 0x108470
FAIL_5E97D6 = 0x5E97D6
VENEER_GW = 0x186864
VENEER_CAST = 0x185E88
N = len(SPECS)               # 6
MAGIC_SLOT = N + 1
LIT_SLOT = N + 2
LIT2_SLOT = N + 3
FUNC_A_SLOT = N + 4
FUNC_B_SLOT = N + 5
FAIL_SLOT = N + 6
GW_SLOT = N + 7
CAST_SLOT = N + 8
POOL_N = N + 9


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

    def br(self, cond, target):
        """16 位条件/无条件短跳（target 已知）。"""
        off = target - (self.addr + 4)
        assert -256 <= off <= 254 and off % 2 == 0, ("br out of range", cond, hex(self.addr), hex(target))
        c = {"beq": 0, "bne": 1, "b": None}[cond]
        if c is None:
            enc = 0xE000 | ((off >> 1) & 0x7FF)
        else:
            enc = 0xD000 | (c << 8) | ((off >> 1) & 0xFF)
        self.b.extend(struct.pack("<H", enc))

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
    elif mode == "lr2":
        a.ins("ldr r3, [sp, #28]")
        a.ins("str r3, [r2, #8]")
        a.ins("ldr r3, [sp, #36]")
        a.ins("str r3, [r2, #0xc]")
    else:
        a.ins("str r1, [r2, #8]")
        a.ins("str ip, [r2, #0xc]")
    a.ins("ldr r3, [r6, #0]")
    a.ins("adds r3, #1")
    a.ins("str r3, [r6, #0]")


def log_custom(a, hook_id, cnt_off, this_reg, arg_reg, seq_r7_off):
    a.ldr("r4", 0)
    a.ins("ldr r2, [r4, #4]")
    a.ins("adds r2, #1")
    a.ins("str r2, [r4, #4]")
    a.ins("ldr r2, [r4, #%d]" % cnt_off)
    a.ins("adds r2, #1")
    a.ins("str r2, [r4, #%d]" % cnt_off)
    a.ins("ldr r2, [r4, #0]")
    a.ins("and r2, r2, #0xff")
    a.ins("lsls r2, r2, #4")
    a.ins("adds r2, #0x40")
    a.ins("add r2, r2, r4")
    a.ins("movs r3, #%d" % hook_id)
    a.ins("str r3, [r2, #0]")
    a.ins("str %s, [r2, #4]" % this_reg)
    a.ins("str %s, [r2, #8]" % arg_reg)
    a.ins("ldr r3, [r7, #%d]" % seq_r7_off)
    a.ins("str r3, [r2, #0xc]")
    a.ins("ldr r3, [r4, #0]")
    a.ins("adds r3, #1")
    a.ins("str r3, [r4, #0]")


def handler_gw(a, hook_id, cnt_off, cont_slot):
    # 进入时: r0 = 0xEDED9606 (来自 244C7A), r1 = 调用者第2参
    a.ins("push {r0, r1, r2, r3, r4, r5, r6, lr}")   # [sp+0]=r0 .. [sp+0x10]=r4 .. [sp+0x18]=r6 [sp+0x1c]=lr
    a.ins("mov r6, r1")          # 保存原 r1
    a.ins("mov r4, r1")          # 重放原 0x244C7C: mov r4, r1
    a.ldr("ip", GW_SLOT)         # ARM 贴片 0x186864（偶地址）
    a.ins("blx ip")              # r0 = getWidget(0xEDED9606) 结果
    a.ins("mov r5, r0")          # 保存 widget 指针
    a.ldr("ip", CAST_SLOT)       # ARM 贴片 0x185e88（偶地址）
    a.ins("blx ip")              # r0 = cast 结果（PAS_WaterLeveling* 或 0）
    # ---- DIAG15 旁路：cast 结果==0 时，用缓存的 WL 实例指针兜底 ----
    cb_at = a.addr
    a.raw(b"\x00\xbf")           # cbz r0, sub_at
    b_at = a.addr
    a.raw(b"\0\0")               # b after_sub
    sub_at = a.addr
    a.ldr("r4", 0)               # r4 = 日志基址
    a.ins("ldr r0, [r4, #0x28]") # 缓存 WL 指针（0 表示没有）
    after_sub = a.addr
    enc, _ = a.ks.asm("cbz r0, #%d" % sub_at, cb_at)
    assert enc and len(enc) == 2
    a.b[cb_at:cb_at + 2] = bytes(enc)
    off = after_sub - (b_at + 4)
    a.b[b_at:b_at + 2] = struct.pack("<H", 0xE000 | ((off >> 1) & 0x7FF))
    a.ins("mov r1, r0")
    # ---- 计数并按「变化」写环 ----
    a.ldr("r4", 0)               # r4 = 日志基址
    a.ins("ldr r2, [r4, #0x24]")
    a.ins("adds r2, #1")
    a.ins("str r2, [r4, #0x24]")
    a.ins("ldr r3, [r4, #0x1C]")
    a.ins("cmp r3, r5")
    b1 = a.addr
    a.raw(b"\0\0")               # bne -> log
    a.ins("ldr r3, [r4, #0x20]")
    a.ins("cmp r3, r1")
    b2 = a.addr
    a.raw(b"\0\0")               # beq -> done
    log_at = a.addr
    a.ins("str r5, [r4, #0x1C]")
    a.ins("str r1, [r4, #0x20]")
    a.ins("ldr r3, [r4, #4]")    # total
    a.ins("adds r3, #1")
    a.ins("str r3, [r4, #4]")
    a.ins("ldr r3, [r4, #0x2C]") # fid6 计数
    a.ins("adds r3, #1")
    a.ins("str r3, [r4, #0x2C]")
    a.ins("ldr r2, [r4, #0]")
    a.ins("and r2, r2, #0xff")
    a.ins("lsls r2, r2, #4")
    a.ins("adds r2, #0x40")
    a.ins("add r2, r2, r4")
    a.ins("movs r3, #%d" % hook_id)
    a.ins("str r3, [r2, #0]")
    a.ins("str r5, [r2, #4]")    # this = widget
    a.ins("str r1, [r2, #8]")    # arg = cast 结果
    a.ins("ldr r3, [r4, #0x24]")
    a.ins("str r3, [r2, #0xc]")  # seq = 调用计数
    a.ins("ldr r3, [r4, #0]")
    a.ins("adds r3, #1")
    a.ins("str r3, [r4, #0]")
    done_at = a.addr
    # 回填两个短跳
    for at, cond in ((b1, "bne"), (b2, "beq")):
        off = (log_at if cond == "bne" else done_at) - (at + 4)
        assert -256 <= off <= 254 and off % 2 == 0
        enc = 0xD000 | ((0 if cond == "beq" else 1) << 8) | ((off >> 1) & 0xFF)
        a.b[at:at + 2] = struct.pack("<H", enc)
    # 恢复：r4 := r1(原)，r0 := cast 结果
    a.ins("str r6, [sp, #16]")   # push 里 r4 的槽
    a.ins("str r1, [sp, #0]")    # push 里 r0 的槽
    a.ins("pop {r0, r1, r2, r3, r4, r5, r6, lr}")
    a.ldr("ip", cont_slot)
    a.ins("bx ip")


def handler(a, hook_id, cnt_off, cont_slot, kind, mode, replay):
    if kind == "gw":
        handler_gw(a, hook_id, cnt_off, cont_slot)
        return
    if kind == "build_req":
        a.ins("push {r0, r1, r2, r3, r4, r5, r6, lr}")
        log_custom(a, hook_id, cnt_off, "r6", "r5", 0x54)
        a.ins("pop {r0, r1, r2, r3, r4, r5, r6, lr}")
        a.ins("add.w r0, r7, #0x20")
        a.ins("mov r1, r6")
        a.ldr("ip", FUNC_A_SLOT)
        a.ins("blx ip")
        a.ldr("ip", cont_slot)
        a.ins("bx ip")
        return
    if kind == "build_res":
        a.ins("push {r0, r1, r2, r3, r4, r5, r6, lr}")
        cb_at = a.addr
        a.raw(b"\x00\xbf")
        a.ins("pop {r0, r1, r2, r3, r4, r5, r6, lr}")
        a.ldr("ip", FAIL_SLOT)
        a.ins("bx ip")
        label = a.addr
        enc, _ = a.ks.asm("cbnz r0, #%d" % label, cb_at)
        assert enc and len(enc) == 2, enc
        a.b[cb_at:cb_at + 2] = bytes(enc)
        a.ins("add.w r0, r7, #0x28")
        a.ldr("ip", FUNC_B_SLOT)
        a.ins("blx ip")
        a.ins("mov r5, r0")
        log_custom(a, hook_id, cnt_off, "r5", "r6", 0x54)
        a.ins("str r5, [sp, #0]")
        a.ins("pop {r0, r1, r2, r3, r4, r5, r6, lr}")
        a.ldr("ip", cont_slot)
        a.ins("bx ip")
        return
    a.ins("push {r0, r1, r2, r3, r4, r5, r6, lr}")
    log_part(a, hook_id, cnt_off, mode)
    if kind == "replay":
        # WL_setAngle：日志基址在 r6；r0=this → 缓存为「当前活 WL 指针」@hdr+0x28（DIAG15 旁路用）
        a.ins("str r0, [r6, #0x28]")
    if kind == "dtor_full":
        # WL_dtor_full：若析构的正是缓存的那个实例 → 清掉（防悬垂）
        a.ins("ldr r2, [r6, #0x28]")
        a.ins("cmp r2, r0")
        clr_at = a.addr
        a.raw(b"\0\0")               # bne clr_done（占位）
        a.ins("movs r2, #0")
        a.ins("str r2, [r6, #0x28]")
        clr_done = a.addr
        off = clr_done - (clr_at + 4)
        assert -256 <= off <= 254 and off % 2 == 0
        a.b[clr_at:clr_at + 2] = struct.pack("<H", 0xD100 | ((off >> 1) & 0xFF))
    a.ins("pop {r0, r1, r2, r3, r4, r5, r6, lr}")
    if kind == "replay":
        a.raw(replay)
    elif kind == "dtor_full":
        a.ins("push {r3, r4, r5, r6, r7, lr}")
        a.ins("add.w r6, r0, #0xa40")
        a.ldr("r3", LIT_SLOT)
    elif kind == "mw_dtor":
        a.ins("push {r3, r4, r7, lr}")
        a.ins("mov r4, r0")
        a.ins("add r7, sp, #0")
        a.ldr("r3", LIT2_SLOT)
    else:
        raise AssertionError(kind)
    a.ldr("ip", cont_slot)
    a.ins("bx ip")


def build_code(origs):
    pool = [(REF["libObj.so"] + LOG, "libObj.so", False)]
    for sp in SPECS:
        name, lib, off, ln, hid, cnt, cont, kind, mode = sp
        pool.append((REF[lib] + cont, lib, True))
    pool.append((MAGIC, None, False))
    pool.append((DTOR_LIT, None, False))
    pool.append((LIT2, None, False))
    pool.append((REF["libObj.so"] + FUNC_610648, "libObj.so", True))
    pool.append((REF["libObj.so"] + FUNC_108470, "libObj.so", False))   # ARM veneer, even (M-35)
    pool.append((REF["libObj.so"] + FAIL_5E97D6, "libObj.so", True))
    pool.append((REF["viewUnified2.so"] + VENEER_GW, "viewUnified2.so", False))    # ARM veneer, even
    pool.append((REF["viewUnified2.so"] + VENEER_CAST, "viewUnified2.so", False))  # ARM veneer, even
    assert len(pool) == POOL_N, len(pool)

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
        if kind == "dtor_full":
            assert ins_list[0].mnemonic == "push" and ins_list[0].op_str == "{r3, r4, r5, r6, r7, lr}"
            assert ins_list[1].mnemonic == "add.w" and ins_list[1].op_str == "r6, r0, #0xa40"
            assert ins_list[2].mnemonic == "ldr" and ins_list[2].op_str == "r3, [pc, #0x80]"
            lit_at = ((ins_list[2].address + 4) & ~3) + 0x80
            lit = struct.unpack_from("<I", fw[lib], lit_at)[0]
            assert lit == DTOR_LIT, hex(lit)
        if kind == "mw_dtor":
            assert ins_list[0].mnemonic == "push" and ins_list[0].op_str == "{r3, r4, r7, lr}"
            assert ins_list[1].mnemonic == "mov" and ins_list[1].op_str == "r4, r0"
            assert ins_list[2].mnemonic == "ldr" and ins_list[2].op_str == "r3, [pc, #0x24]"
            assert ins_list[3].mnemonic == "add" and ins_list[3].op_str == "r7, sp, #0"
            lit_at = ((ins_list[2].address + 4) & ~3) + 0x24
            lit = struct.unpack_from("<I", fw[lib], lit_at)[0]
            assert lit == LIT2, hex(lit)
        if kind == "build_req":
            assert ins_list[0].mnemonic == "add.w" and ins_list[0].op_str == "r0, r7, #0x20", ins_list[0].op_str
            assert ins_list[1].mnemonic == "mov" and ins_list[1].op_str == "r1, r6", ins_list[1].op_str
            assert ins_list[2].mnemonic == "bl" and ins_list[2].op_str == "#0x610648", ins_list[2].op_str
            assert ins_list[2].address + 4 == off + ln, hex(ins_list[2].address)
        if kind == "build_res":
            assert ins_list[0].mnemonic == "cbz" and ins_list[0].op_str == "r0, #0x5e97d6", ins_list[0].op_str
            assert ins_list[1].mnemonic == "add.w" and ins_list[1].op_str == "r0, r7, #0x28", ins_list[1].op_str
            assert ins_list[2].mnemonic == "blx" and ins_list[2].op_str == "#0x108470", ins_list[2].op_str
            assert ins_list[2].address + 4 == off + ln, hex(ins_list[2].address)
        if kind == "gw":
            assert ins_list[0].mnemonic == "mov" and ins_list[0].op_str == "r4, r1", ins_list[0].op_str
            assert ins_list[1].mnemonic == "blx" and ins_list[1].op_str == "#0x186864", ins_list[1].op_str
            assert ins_list[2].mnemonic == "blx" and ins_list[2].op_str == "#0x185e88", ins_list[2].op_str
            assert ins_list[2].address + 4 == off + ln, hex(ins_list[2].address)
            # 复核两个 veneer 确实是 ARM 态贴片（ldr pc,[ip,#..]），且偶地址
            arm1 = next(md_arm.disasm(fw[lib][VENEER_GW:VENEER_GW + 8], VENEER_GW))
            arm2 = next(md_arm.disasm(fw[lib][VENEER_CAST:VENEER_CAST + 8], VENEER_CAST))
            assert arm1.mnemonic.startswith("add") and "ip" in arm1.op_str, arm1.mnemonic
            assert arm2.mnemonic.startswith("add") and "ip" in arm2.op_str, arm2.mnemonic
        origs.append(raw)

    code, pool, obj, on_off = build_code(origs)

    hooks = []
    for i, sp in enumerate(SPECS):
        name, lib, off, ln, hid, cnt, cont, kind, mode = sp
        target = REF[lib] + off
        entry = HANDLER_STRIDE * i + 1
        tmpl = JMP4 + struct.pack("<I", entry) + b"\x00\xbf" * ((ln - 8) // 2)
        assert len(tmpl) == ln, (name, len(tmpl))
        ins = next(md.disasm(tmpl[:4], target))
        imm = int(ins.op_str.split("#")[-1].rstrip("]"), 0)
        assert ((target + 4) & ~3) + imm == target + 4, (name, hex(target), ins.op_str)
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
                         b"DIAG15 feedfix".ljust(32, b"\0"), len(code), fnv1a32(code),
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
    print("\n[反汇编 GW handler]")
    a = obj
    for ins in md.disasm(code[5 * HANDLER_STRIDE:6 * HANDLER_STRIDE], 5 * HANDLER_STRIDE):
        print("  0x%03X  %-12s %-9s %s" % (ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

