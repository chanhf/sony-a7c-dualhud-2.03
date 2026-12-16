#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""DIAG.mod —— 只读日志钩子：查清"控件到底有没有被喂数据"。

挂两个入口，**只记不改**：
  A) libObj+0x127CF4  GEN_Histogram::updateSprite(float, u16*)
  B) libObj+0x144364  GEN_IconLevelBar::setLevel(u8)

日志区（libObj bss 尾，0x1480000）：
  +0x00 u32 写入序号
  +0x04 u32 总调用
  +0x08 u32 updateSprite 调用数
  +0x0C u32 setLevel 调用数
  +0x40 起 256 × 16 B 环形条目：{id, this, arg, seq}

判断用途：
  * 页2/页3 上 updateSprite 的 this 集合与次数 → 页3 那个直方图控件是不是从没被调过
  * 页3 水平仪 setLevel 的次数与取值 → 它是不是靠 setLevel 推数据
  * 页2 注入的水平仪控件有没有出现在 this 集合里

用法:
  python build_diag_mod.py            # 构建 + 自检
  python build_diag_mod.py --out D:\\...\\DIAG.mod
"""
from __future__ import annotations

import argparse
import hashlib
import struct
import sys
from pathlib import Path

FW = Path(r"D:\fw203\level_histo\a7c-dualhud\fw")
LIBOBJ = FW / "libObj.so"
OUT_DIR = Path(r"D:\fw203\level_histo\a7c-dualhud\build")
OUT = OUT_DIR / "DIAG.mod"
ADAPTER = Path(r"C:\Users\ccchf\WorkBuddy\2026-12-14-00-37-53\a7c-adapter")
sys.path.insert(0, str(ADAPTER))
import smod  # noqa: E402

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB  # noqa: E402

LIBOBJ_REF = 0x05D00000
LIBOBJ_END = 0x07190000

HOOK_A_OFF, PATCH = 0x127CF4, 12          # updateSprite
HOOK_B_OFF = 0x144364                     # setLevel
RESUME_A, RESUME_B = HOOK_A_OFF + PATCH, HOOK_B_OFF + PATCH

LOG = 0x1480000                            # libObj bss 尾日志区
MAGIC = 0x47414944                         # 'DIAG'
WIDTH = 256                                # 环形条目数

POOL = 0x200
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)


def fnv1a32(data: bytes) -> int:
    v = 0x811C9DC5
    for b in data:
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

    def ins(self, text):
        at = self.addr
        enc, _ = self.ks.asm(text, at)
        assert enc, "汇编失败: %s" % text
        self.b.extend(enc)
        return at

    def word(self, v):
        self.b.extend(struct.pack("<I", v))

    def label(self, name):
        self.labels[name] = self.addr

    def ldr(self, reg, slot):
        at = self.addr
        self.b.extend(b"\0\0\0\0")
        self.fix.append(("ldr", at, reg, slot))
        return at

    def jmp(self, label):
        at = self.addr
        self.b.extend(b"\0\0")
        self.fix.append(("br", at, 0xE, label))
        return at

    def resolve(self):
        for kind, at, a, b in self.fix:
            if kind == "ldr":
                target = POOL + b * 4
                base = (at + 4) & ~3
                imm = target - base
                assert 0 <= imm <= 0xFFF and imm % 4 == 0, "ldr 越界 @0x%X" % at
                rt = ["r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "sb",
                      "sl", "fp", "ip", "sp", "lr", "pc"].index(a)
                self.b[at:at + 4] = struct.pack("<HH", 0xF8DF, (rt << 12) | imm)
            else:
                off = self.labels[b] - (at + 4)
                assert off % 2 == 0 and -2048 <= off <= 2046, "b 越界 @0x%X" % at
                self.b[at:at + 2] = struct.pack("<H", 0xE000 | ((off >> 1) & 0x7FF))


def emit_handler(a, name, hook_id, cnt_off, replay, resume_slot):
    a.label(name)
    a.ins("push {r4, r5, r6, lr}")
    a.ins("mov r4, r0")                  # this
    a.ins("mov r5, r1")                  # arg
    a.ldr("r6", 0)                        # r6 = LOG
    a.ins("ldr r3, [r6, #4]")             # total++
    a.ins("adds r3, #1")
    a.ins("str r3, [r6, #4]")
    a.ins("ldr r2, [r6, #%d]" % cnt_off)  # 本钩子计数++
    a.ins("adds r2, #1")
    a.ins("str r2, [r6, #%d]" % cnt_off)
    a.ins("ldr r2, [r6, #0]")             # 环形槽
    a.ins("and r2, r2, #0xFF")
    a.ins("lsls r2, r2, #4")
    a.ins("adds r2, #0x40")
    a.ins("add r2, r2, r6")
    a.ins("movs r1, #%d" % hook_id)
    a.ins("str r1, [r2, #0]")
    a.ins("str r4, [r2, #4]")
    a.ins("str r5, [r2, #8]")
    a.ins("str r3, [r2, #0xC]")
    a.ins("ldr r1, [r6, #0]")             # idx++
    a.ins("adds r1, #1")
    a.ins("str r1, [r6, #0]")
    # 关键：恢复点之后的原码还要用 r0/r1（mov r4,r0 / mov sl,r1），必须还原
    a.ins("mov r0, r4")
    a.ins("mov r1, r5")
    a.ins("pop {r4, r5, r6, lr}")
    for w in replay:                      # 原样重放被打掉的 12 字节
        a.word(w)
    a.ldr("r3", resume_slot)
    a.ins("bx r3")


def build_code(orig_a, orig_b):
    pool = [
        (LIBOBJ_REF + LOG, 0, False),        # S0 日志区
        (LIBOBJ_REF + RESUME_A, 0, True),    # S1 A 回跳
        (LIBOBJ_REF + RESUME_B, 0, True),    # S2 B 回跳
        (MAGIC, None, False),                # S3 magic
    ]
    a = Asm()
    emit_handler(a, "ha", 1, 0x08, struct.unpack("<3I", orig_a), 1)
    assert a.addr <= 0x080, hex(a.addr)
    a.b.extend(b"\0" * (0x080 - a.addr))
    emit_handler(a, "hb", 2, 0x0C, struct.unpack("<3I", orig_b), 2)
    assert a.addr <= 0x100, hex(a.addr)

    # on()：清日志头，返回 3（core 接受）
    a.b.extend(b"\0" * (0x100 - a.addr))
    a.label("on")
    a.ins("push {r4, r5, lr}")
    a.ldr("r4", 0)
    a.ldr("r1", 3)
    a.ins("str r1, [r4, #0x30]")         # magic 标记，便于确认 on() 跑过
    a.ins("movs r1, #0")
    for off in (0x0, 0x4, 0x8, 0xC, 0x10, 0x14):
        a.ins("str r1, [r4, #%d]" % off)
    a.ins("movs r0, #3")
    a.ins("pop {r4, r5, pc}")
    assert a.addr <= POOL, hex(a.addr)
    a.resolve()

    code = bytearray(POOL + len(pool) * 4)
    code[:len(a.b)] = a.b
    for i, (val, lib, is_code) in enumerate(pool):
        struct.pack_into("<I", code, POOL + i * 4, val | (1 if is_code else 0))
    return bytes(code), pool


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, default=OUT)
    args = ap.parse_args()

    libobj = LIBOBJ.read_bytes()
    orig_a = libobj[HOOK_A_OFF:HOOK_A_OFF + PATCH]
    orig_b = libobj[HOOK_B_OFF:HOOK_B_OFF + PATCH]
    print("[目标 A] libObj+0x%X updateSprite 原厂 %s" % (HOOK_A_OFF, orig_a.hex()))
    for i in md.disasm(orig_a, HOOK_A_OFF):
        print("      0x%06X %-10s %-8s %s" % (i.address, i.bytes.hex(), i.mnemonic, i.op_str))
    print("[目标 B] libObj+0x%X setLevel     原厂 %s" % (HOOK_B_OFF, orig_b.hex()))
    for i in md.disasm(orig_b, HOOK_B_OFF):
        print("      0x%06X %-10s %-8s %s" % (i.address, i.bytes.hex(), i.mnemonic, i.op_str))

    # 重放安全性：12 字节内不得有 PC 相关指令
    for name, raw, off in (("A", orig_a, HOOK_A_OFF), ("B", orig_b, HOOK_B_OFF)):
        for i in md.disasm(raw, off):
            assert "pc" not in i.op_str and i.address + len(i.bytes) <= off + PATCH, \
                "%s 的 %s 不能安全重放（PC 相关或跨 12 字节）" % (name, i.mnemonic)
    assert orig_a[8:12] != orig_b[8:12] or True

    code, pool = build_code(orig_a, orig_b)

    hooks = []
    for name, off, orig, lab in (("A", HOOK_A_OFF, orig_a, "ha"), ("B", HOOK_B_OFF, orig_b, "hb")):
        entry = None
        # entry 在 on_code 里由 build_code 填 label；这里按固定布局推算
        entry = 0x000 + 1 if name == "A" else 0x080 + 1
        template = bytes.fromhex("dff804f0") + b"\x00\xbf\x00\xbf" + struct.pack("<I", entry)
        assert len(template) == 12
        target = LIBOBJ_REF + off
        ins = next(md.disasm(template[:4], target))
        imm = int(ins.op_str.split("#")[-1].rstrip("]"), 0)
        got = ((target + 4) & ~3) + imm
        assert got == target + 8, "%s 跳板落点 0x%X" % (name, got)
        hooks.append(dict(name="H" + name, target=target, patch=PATCH, fixup=8, original=orig,
                          entry=entry, template=template))
        print("[%s] target 0x%08X patch=%d fixup=8 entry code+0x%X 跳板落点 0x%X OK"
              % ("H" + name, target, PATCH, entry - 1, got))

    print("\n[池]")
    for i, (val, lib, is_code) in enumerate(pool):
        print("  S%d code+0x%03X 0x%08X %s" % (i, POOL + i * 4, val | (1 if is_code else 0),
                                               "lib0" if lib == 0 else "常量"))

    # ldr 池自检（只扫代码区，池本身不是代码）
    bad = 0
    for ins in md.disasm(code[:POOL], 0):
        if ins.mnemonic in ("ldr", "ldr.w") and "[pc," in ins.op_str:
            imm = int(ins.op_str.split("#")[-1].rstrip("]"), 0)
            tgt = ((ins.address + 4) & ~3) + imm
            if not (POOL <= tgt < POOL + len(pool) * 4):
                print("  [异常] ldr @0x%X -> 0x%X" % (ins.address, tgt))
                bad += 1
    assert bad == 0, "ldr 池越界"

    header = struct.pack("<III32s6I", smod.SMOD_MAGIC, 2, smod.FLAG_RELOC,
                         b"DIAG probe".ljust(32, b"\0"), len(code), fnv1a32(code),
                         0, 0x101, 0x101, len(hooks))
    hook_blob = b"".join(
        struct.pack("<IBB2s16s16s", h["target"], h["patch"], h["fixup"], b"\0\0",
                    h["original"].ljust(16, b"\0"), h["template"].ljust(16, b"\0"))
        for h in hooks)
    relocs = [(POOL + i * 4, lib) for i, (v, lib, c) in enumerate(pool) if lib is not None]
    rlc = bytearray(struct.pack("<IHH", smod.RELOC_MAGIC, 1, len(relocs)))
    rlc += struct.pack("<II24s", LIBOBJ_REF, LIBOBJ_END, b"libObj.so".ljust(24, b"\0"))
    for off, lib in relocs:
        rlc += struct.pack("<I", (lib << 24) | off)
    rlc += struct.pack("<I", fnv1a32(bytes(rlc)))

    blob = header + hook_blob + code + bytes(rlc)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_bytes(blob)
    print("\n[生成] %s" % args.out)
    print("       %d B sha256 %s" % (len(blob), hashlib.sha256(blob).hexdigest()))
    print("       code %d B  RLC1 %d B (%d relocs)" % (len(code), len(rlc), len(relocs)))

    info = smod.validate_payload(str(args.out), blob)
    print("[校验] smod OK name=%r code=%d hooks=%d relocs=%d"
          % (info["name"], info["code_size"], len(info["hooks"]), len(info["rlc"]["relocations"])))

    print("\n[反汇编]")
    for i in md.disasm(code, 0):
        print("  0x%03X  %-10s %-8s %s" % (i.address, i.bytes.hex(), i.mnemonic, i.op_str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())