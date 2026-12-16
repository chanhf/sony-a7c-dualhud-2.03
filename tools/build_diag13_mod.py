#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""DIAG13.mod —— 只读观测「建版式取记录」链（libObj 0x5E9778 函数体内）+ WL 关联计数。

SMOD v2 最多 8 个钩，所以本版只留 5 个钩：
  fid1 WL_setAngle  viewUnified2 0x8450A8   （看 WL 活着收角度的窗口）
  fid2 WL_dtor_full viewUnified2 0x844EE8   （WL 完整析构）
  fid3 MW_dtor      libObj      0x5EA8DC   （整页 ManagedWidget 批量析构）
  fid4 BuildReq     libObj      0x5E9794 10B（add.w r0,r7,#0x20; mov r1,r6; bl 0x610648）
           this = r6（请求的 resID）  arg = r5（0x5E9778 的第 3 参）  seq = [r7+0x54]（0x5E9778 的调用者）
           重放 add.w/mov + blx 0x610648 → 回 0x5E979E
  fid5 BuildRes     libObj      0x5E97C4 10B（cbz r0,#0x5e97d6; add.w r0,r7,#0x28; blx 0x108470）
           this = r0（0x108470 返回的记录自身 id）  arg = r6（请求 id）  seq = [r7+0x54]（调用者）
           重放：r0==0 → 直接回 0x5E97D6（失败分支）；否则 add + blx 0x108470 → 日志 → 回 0x5E97CE(cmp r0,r6)
  —— 只记录、不改行为（寄存器/栈/标志与原执行一致）。
  —— 不挂 0x5E9778 入口（B67 教训：入口可能被 ARM 态 blx 调用）。

日志 magic = 0x58333144 ('D13X')，5 个计数 +0x08..+0x18。
用法: python build_diag13_mod.py
"""
from __future__ import annotations

import hashlib
import struct
import sys
from pathlib import Path

FW = Path(r"D:\fw203\level_histo\a7c-dualhud\fw")
OUT = Path(r"D:\fw203\level_histo\a7c-dualhud\build\DIAG13.mod")
ADAPTER = Path(r"C:\Users\ccchf\WorkBuddy\2026-12-14-00-37-53\a7c-adapter")
sys.path.insert(0, str(ADAPTER))
import smod  # noqa: E402

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB  # noqa: E402

LIB_RANGES = [("libObj.so", 0x05D00000, 0x07190000),
              ("viewUnified2.so", 0x155E6000, 0x16385000)]
REF = {n: lo for n, lo, _ in LIB_RANGES}
LOG = 0x1480000
MAGIC = 0x58333144   # 'D13X' = DIAG13
WIDTH = 256

HANDLER_STRIDE = 0x80
POOL = 0x400
JMP4 = bytes.fromhex("dff800f0")
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)

# name, lib, off, patch_len, fid, cnt_off, cont, kind, mode
SPECS = [
    ("WL_setAngle",  "viewUnified2.so", 0x8450A8, 8,  1, 0x08, 0x8450B0, "replay",    "r2lr"),
    ("WL_dtor_full", "viewUnified2.so", 0x844EE8, 8,  2, 0x0C, 0x844EF0, "dtor_full", "lr2"),
    ("MW_dtor",      "libObj.so",       0x5EA8DC, 8,  3, 0x10, 0x5EA8E4, "mw_dtor",   "lr2"),
    ("BuildReq",     "libObj.so",       0x5E9794, 10, 4, 0x14, 0x5E979E, "build_req", "req"),
    ("BuildRes",     "libObj.so",       0x5E97C4, 10, 5, 0x18, 0x5E97CE, "build_res", "res"),
]
DTOR_LIT = 0x33F348          # 0x844F70 处的字面量
LIT2 = 0x00DE849E            # 0x5EA8E0 处的字面量（pc+0x24）
FUNC_610648 = 0x610648       # 按 id 取记录
FUNC_108470 = 0x108470       # 取记录自身 id
FAIL_5E97D6 = 0x5E97D6
N = len(SPECS)               # 5
MAGIC_SLOT = N + 1
LIT_SLOT = N + 2
LIT2_SLOT = N + 3
FUNC_A_SLOT = N + 4
FUNC_B_SLOT = N + 5
FAIL_SLOT = N + 6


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
    """新钩子的日志：r4=日志基址（调用方已 push r0..r6,lr）；clobber r2,r3,r4。
    条目：{fid, this=this_reg, arg=arg_reg, seq=[r7+seq_r7_off]}。"""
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


def handler(a, hook_id, cnt_off, cont_slot, kind, mode, replay):
    if kind == "build_req":
        # 挂 0x5E9794(10B): add.w r0,r7,#0x20 ; mov r1,r6 ; bl 0x610648  | cont = 0x5E979E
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
        # 挂 0x5E97C4(10B): cbz r0,#0x5e97d6 ; add.w r0,r7,#0x28 ; blx 0x108470
        a.ins("push {r0, r1, r2, r3, r4, r5, r6, lr}")
        cb_at = a.addr
        a.raw(b"\x00\xbf")              # cbnz 占位，稍后回填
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
    # 0x108470 是 ARM 态 PLT 贴片（原码 0x5E97CA 是 Thumb `blx #imm` → 切 ARM 态调用）：
    # blx 寄存器时 bit0=0 才进 ARM 态，所以这里绝不能 |1（v1 就是栽在这，见 KNOWN_BUGS M-35）
    pool.append((REF["libObj.so"] + FUNC_108470, "libObj.so", False))
    pool.append((REF["libObj.so"] + FAIL_5E97D6, "libObj.so", True))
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
                         b"DIAG13 probe".ljust(32, b"\0"), len(code), fnv1a32(code),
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
    for ins in md.disasm(code[:POOL], 0):
        print("  0x%03X  %-12s %-9s %s" % (ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())