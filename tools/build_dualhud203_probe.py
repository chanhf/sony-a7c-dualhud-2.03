#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""DualHud203.mod —— A7C (ILCE-7C FW2.03) 第2页「直方图 + 实时水平仪」同屏（SMOD v2）。

最终方案（DIAG13~15 实测验证，见 KNOWN_BUGS M-33..M-38）：
  H0  libObj+0x5E979A  (12B, fixup 6/12B 模板)  建版式取记录点：
      若 id == 0x0200802A 且 armed → [r0] = 载荷区记录指针（S01 同屏记录：0xD1073927 保持直方图 0x70B9EA19，
      0x99AD7B65 的元素 0xED8B542C → 0x94C9CEA8 水平仪元素）。
  H1  vu2+0x8450A8  (8B)  PAS_WaterLeveling::setAngle：每次调用把 r0(this) 存进 scratch+0x0C（wlptr）。
  H2  vu2+0x844EE8  (8B)  WL 完整析构：若析构的 this == wlptr → 清 0（防悬垂）。
  H3  vu2+0x244C7C  (10B) wrap 里 getWidget(0xEDED9606) + cast：结果 0 且 armed 时，
      把 r0 换成 wlptr（DIAG14 已证：页2 控件表里没有 0xEDED9606），原代码随后自己调 vt[0x1b4]=setAngle。
  H4  vu2+0x844D88  (8B)  PAS_WaterLeveling 绘制入口（vtable+0x1BC）：第一帧绘制前做 shift_wl，
      消掉切页过渡「先按 67 画 1 秒再跳到 41」（M-45）。
  注意 0x186864 / 0x185e88 是 ARM 态 PLT 贴片，必须传偶地址（M-35 教训）。

scratch（64B）= libObj+0x1468C00:
  +0x00 magic('DH2')  +0x04 armed  +0x08 setAngle 次数  +0x0C wlptr  +0x10 旁路次数  +0x14 换记录次数
载荷区 = libObj+0x1468000: [4B tag 0x7E00802A][2892B 记录]

用法: python build_dualhud203_mod.py
"""
from __future__ import annotations

import hashlib
import struct
import sys
from pathlib import Path

FW = Path(r"D:\fw203\level_histo\a7c-dualhud\fw")
UXC = FW / "viewStlrec.uxc"
LIBOBJ = FW / "libObj.so"
VU2 = FW / "viewUnified2.so"
OUT_DIR = Path(r"D:\fw203\level_histo\a7c-dualhud\build")
OUT = OUT_DIR / "DualHud203_probe.mod"
ADAPTER = Path(r"C:\Users\ccchf\WorkBuddy\2026-12-14-00-37-53\a7c-adapter")
sys.path.insert(0, str(ADAPTER))
import smod  # noqa: E402

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_ARM  # noqa: E402
from keystone import Ks, KS_ARCH_ARM, KS_MODE_THUMB  # noqa: E402

LIB_RANGES = [
    ("libObj.so", 0x05D00000, 0x07190000),
    ("viewUnified2.so", 0x155E6000, 0x16385000),
]
LIBOBJ_REF, VU2_REF = 0x05D00000, 0x155E6000

HOOK0_OFF, HOOK0_LEN = 0x5E979A, 12      # libObj 记录构造点
HOOK1_OFF, HOOK1_LEN = 0x8450A8, 8       # vu2 WL_setAngle
HOOK2_OFF, HOOK2_LEN = 0x844EE8, 8       # vu2 WL_dtor_full
HOOK3_OFF, HOOK3_LEN = 0x244C7C, 10      # vu2 wrap getWidget/cast
HOOK4_OFF, HOOK4_LEN = 0x844D88, 8       # vu2 WL draw（vtable+0x1BC）入口：第一帧绘制前就上移
HOOK5_OFF, HOOK5_LEN = 0x244CAE, 12      # vu2 第二条 setter 路径（0x244C9C(x,y) 里 getWidget(0xEDED9606)+cast 之后）：
                                         # 纯探针，只记录 lookup 结果与 (x,y)，不替换指针、不碰虚表（改造自 4064B 实验包）
CTOR_OFF = 0x610648
RESUME0 = 0x5E97A6
RESUME1 = 0x8450B0
RESUME2 = 0x844EF0
RESUME3 = 0x244C86
RESUME4 = 0x844D90                      # H4 回跳（重放 push.w/mov r5,r0/sub sp 后）
RESUME5 = 0x244CBA                      # H5：lookup 非空 → 回到 vmov s15,r8 之后
RESUME5B = 0x244CDE                     # H5：lookup 为空 → 原 cbz 目标（add.w r7/r7,#8; epilogue）
VENEER_GW = 0x186864                     # ARM 态贴片（偶地址）
VENEER_CAST = 0x185E88                   # ARM 态贴片（偶地址）
DTOR_LIT = 0x33F348

SCRATCH = 0x1468C00
PAYLOAD_DST = 0x1468000
RES_ID_HIST = 0x0200802A
TAG = 0x7E00802A
MAGIC = 0x32444844                       # 'DH2'

POOL = 0x2E0               # 0x280→0x2E0：H4(0x1E0) + H5(0x240) 两段
SHIFT_OFF = 0x320          # 26px 上移补丁代码区（跟在 pool 后面）
PAYLOAD_OFF = 0x410        # 载荷起点（shift_wl 表到 0x404）

# 页2 WL 对象相对页3原生 差 26px 的 78 个几何字段（wl_cap2 vs wl_cap3 全量差分）
SHIFT_FLOAT_Y = [0x050, 0x060, 0x094, 0x0e0, 0x114, 0x238, 0x26c, 0x2b8, 0x2ec, 0x364,
                 0x458, 0x48c, 0x4d8, 0x50c, 0x584, 0x678, 0x6ac, 0x6f8, 0x72c, 0x7a4,
                 0x898, 0x8cc, 0x918, 0x94c, 0x9c4, 0xab8, 0xaec, 0xb38, 0xb6c, 0xbe4]
SHIFT_U16_T = [0xa2, 0xa6, 0xaa, 0xae, 0x122, 0x126, 0x12a, 0x12e,
               0x27a, 0x27e, 0x282, 0x286, 0x2fa, 0x2fe, 0x302, 0x306,
               0x49a, 0x49e, 0x4a2, 0x4a6, 0x51a, 0x51e, 0x522, 0x526,
               0x6ba, 0x6be, 0x6c2, 0x6c6, 0x73a, 0x73e, 0x742, 0x746,
               0x8da, 0x8de, 0x8e2, 0x8e6, 0x95a, 0x95e, 0x962, 0x966,
               0xafa, 0xafe, 0xb02, 0xb06, 0xb7a, 0xb7e, 0xb82, 0xb86]

ks = Ks(KS_ARCH_ARM, KS_MODE_THUMB)
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
md_arm = Cs(CS_ARCH_ARM, CS_MODE_ARM)
COND_EQ, COND_NE = 0x0, 0x1


def fnv1a32(data: bytes) -> int:
    v = 0x811C9DC5
    for b in data:
        v = ((v ^ b) * 0x01000193) & 0xFFFFFFFF
    return v


class Asm:
    def __init__(self):
        self.b = bytearray()
        self.fix: list[tuple] = []
        self.labels: dict[str, int] = {}

    @property
    def addr(self) -> int:
        return len(self.b)

    def ins(self, text: str) -> int:
        at = self.addr
        enc, _ = ks.asm(text, at)
        assert enc, f"汇编失败: {text}"
        self.b.extend(enc)
        return at

    def label(self, name: str):
        self.labels[name] = self.addr

    def ldr(self, reg: str, slot: int) -> int:
        at = self.addr
        self.b.extend(b"\0\0\0\0")
        self.fix.append(("ldr", at, reg, slot))
        return at

    def addpc(self, reg: str, target_off: int) -> int:
        at = self.addr
        self.b.extend(b"\x00\x00\x00\x00")
        self.fix.append(("addpc", at, reg, target_off))
        return at

    def br(self, cond: int, label: str) -> int:
        at = self.addr
        self.b.extend(b"\x00\xbf")
        self.fix.append(("br", at, cond, label))
        return at

    def bl(self, label: str) -> int:
        at = self.addr
        self.b.extend(b"\0\0\0\0")
        self.fix.append(("bl", at, 0, label))
        return at

    def adr(self, reg: str, label: str) -> int:
        at = self.addr
        self.b.extend(b"\0\0\0\0")
        self.fix.append(("adr", at, reg, label))
        return at

    def resolve(self):
        for kind, at, a, b in self.fix:
            if kind == "ldr":
                target = POOL + b * 4
                base = (at + 4) & ~3
                imm = target - base
                assert 0 <= imm <= 0xFFF and imm % 4 == 0, f"ldr 越界 @0x{at:X} imm={imm:#x}"
                rt = ["r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "sb",
                      "sl", "fp", "ip", "sp", "lr", "pc"].index(a)
                self.b[at:at + 4] = struct.pack("<HH", 0xF8DF, (rt << 12) | imm)
            elif kind == "addpc":
                enc, _ = ks.asm(f"add {a}, pc, #{b}", at)
                assert enc and len(enc) == 4, f"addpc 失败 @0x{at:X} {enc}"
                ins = next(Cs(CS_ARCH_ARM, CS_MODE_THUMB).disasm(bytes(enc), at))
                imm = int(ins.op_str.split("#")[-1].rstrip("]"), 0)
                got = ((at + 4) & ~3) + imm
                assert got == b, f"add pc 落点 0x{got:X} != 0x{b:X}"
                self.b[at:at + 4] = bytes(enc)
            elif kind == "bl":
                enc, _ = ks.asm(f"bl #{self.labels[b]}", at)
                assert enc and len(enc) == 4, f"bl 失败 @0x{at:X} {enc}"
                self.b[at:at + 4] = bytes(enc)
            elif kind == "adr":
                tgt = self.labels[b]
                enc, _ = ks.asm(f"add {a}, pc, #{tgt}", at)
                assert enc and len(enc) == 4, f"adr 失败 @0x{at:X} {enc}"
                ins = next(Cs(CS_ARCH_ARM, CS_MODE_THUMB).disasm(bytes(enc), at))
                imm = int(ins.op_str.split("#")[-1].rstrip("]"), 0)
                got = ((at + 4) & ~3) + imm
                assert got == tgt, f"adr 落点 0x{got:X} != 0x{tgt:X}"
                self.b[at:at + 4] = bytes(enc)
            else:
                tgt = self.labels[b]
                off = tgt - (at + 4)
                if a == 0xE:
                    assert off % 2 == 0 and -2048 <= off <= 2046, f"b 越界 @0x{at:X}"
                    self.b[at:at + 2] = struct.pack("<H", 0xE000 | ((off >> 1) & 0x7FF))
                else:
                    assert off % 2 == 0 and -256 <= off <= 254, f"bcond 越界 @0x{at:X}"
                    self.b[at:at + 2] = struct.pack("<H", 0xD000 | (a << 8) | ((off >> 1) & 0xFF))


def extract(uxc: bytes, slot: int):
    assert uxc[:4] == b"uxc\x07"
    rec_base = 0x10 + uxc[0x0C] * 2 + 6
    val = struct.unpack_from("<H", uxc, 0x10 + slot * 2)[0]
    off = rec_base + val * 4
    total = struct.unpack_from("<I", uxc, off + 0x20)[0]
    return uxc[off:off + total], off


def build_payload(uxc: bytes):
    rec, off = extract(uxc, 0x2A)
    assert len(rec) == 2892, len(rec)
    assert struct.unpack_from("<I", rec, 0x20F)[0] == 0x70B9EA19   # 直方图母版 D1073927 原样保留
    assert struct.unpack_from("<I", rec, 0x42C)[0] == 0xED8B542C   # 0x99AD7B65 的公共元素
    rec_p = bytearray(rec)
    struct.pack_into("<I", rec_p, 0x42C, 0x94C9CEA8)               # → 水平仪元素（S01 同屏）
    blob = struct.pack("<I", TAG) + bytes(rec_p)
    blob += b"\0" * ((-len(blob)) % 4)
    return blob, off


def build_code(payload: bytes):
    pool = [
        (LIBOBJ_REF + SCRATCH, 0, False),           # S0 scratch
        (LIBOBJ_REF + CTOR_OFF, 0, True),           # S1 Ctor
        (LIBOBJ_REF + RESUME0, 0, True),            # S2 H0 回跳
        (LIBOBJ_REF + PAYLOAD_DST, 0, False),       # S3 记录指针 = 缓冲基址（[4B tag][2892B 记录]，与旧桩 buf=lo+BUF_OFF 一致）
        (RES_ID_HIST, None, False),                 # S4 0x0200802A
        (VU2_REF + RESUME1, 1, True),               # S5 H1 回跳
        (VU2_REF + RESUME2, 1, True),               # S6 H2 回跳
        (VU2_REF + RESUME3, 1, True),               # S7 H3 回跳
        (VU2_REF + VENEER_GW, 1, False),            # S8 ARM 贴片（偶）
        (VU2_REF + VENEER_CAST, 1, False),          # S9 ARM 贴片（偶）
        (DTOR_LIT, None, False),                    # S10
        (MAGIC, None, False),                       # S11
        (VU2_REF + RESUME4, 1, True),               # S12 H4 回跳
        (VU2_REF + RESUME5, 1, True),               # S13 H5 非空回跳 0x244CBA
        (VU2_REF + RESUME5B, 1, True),              # S14 H5 空回跳 0x244CDE
        (VU2_REF + 0xB7C6D0, 1, False),             # S15 PAS_WaterLeveling 虚表（运行时 0x17AA46D0 相对基准）
    ]
    a = Asm()

    # ===== H0：建版式取记录点，换 S01 记录 =====
    a.label("h0")
    a.ins("push {r4, r5, r6, lr}")
    a.ins("mov r4, r1")
    a.ldr("r3", 1)
    a.ins("blx r3")                              # Ctor(dst, id)
    a.ldr("r5", 0)                               # scratch
    a.ins("ldr r2, [r5, #4]")                    # armed?
    a.ins("cmp r2, #1")
    a.br(COND_NE, "h0_skip")
    a.ldr("r2", 4)                               # 0x0200802A
    a.ins("cmp r4, r2")
    a.br(COND_NE, "h0_skip")
    a.ldr("r2", 3)
    a.ins("str r2, [r0]")                        # 换记录指针
    a.ins("ldr r2, [r5, #0x14]")
    a.ins("adds r2, #1")
    a.ins("str r2, [r5, #0x14]")
    a.label("h0_skip")
    a.ins("add.w r1, r7, #0x20")
    a.ins("add.w r0, r7, #0x28")
    a.ins("pop {r4, r5, r6, lr}")
    a.ldr("r3", 2)
    a.ins("bx r3")
    assert a.addr <= 0x080, hex(a.addr)

    # ===== H1：WL_setAngle —— 缓存 this → scratch+0x0C =====
    a.b.extend(b"\0" * (0x080 - a.addr))
    a.label("h1")
    a.ins("push {r0, r1, r2, r3, r4, r5, r6, lr}")
    a.ldr("r4", 0)
    a.ins("ldr r2, [r4, #8]")
    a.ins("adds r2, #1")
    a.ins("str r2, [r4, #8]")
    a.ins("str r0, [r4, #0x0C]")
    a.ins("ldr r2, [r4, #4]")                    # armed?
    a.ins("cmp r2, #1")
    a.br(COND_NE, "h1_pop")
    a.ins("cmp r0, #0")
    a.br(COND_EQ, "h1_pop")
    a.bl("shift_wl")                             # 26px 上移补偿（顶==67 时做一次）
    a.label("h1_pop")
    a.ins("pop {r0, r1, r2, r3, r4, r5, r6, lr}")
    a.b.extend(bytes.fromhex("2de9f04f2ded048b"))  # 原厂 8B
    a.ldr("ip", 5)
    a.ins("bx ip")
    assert a.addr <= 0x0C0, hex(a.addr)

    # ===== H2：WL_dtor_full —— 析构的正是缓存的指针就清 0 =====
    a.b.extend(b"\0" * (0x0C0 - a.addr))
    a.label("h2")
    a.ins("push {r0, r1, r2, r3, r4, r5, r6, lr}")
    a.ldr("r4", 0)
    a.ins("ldr r2, [r4, #0x0C]")
    a.ins("cmp r2, r0")
    a.br(COND_NE, "h2_skip")
    a.ins("movs r2, #0")
    a.ins("str r2, [r4, #0x0C]")
    a.label("h2_skip")
    a.ins("pop {r0, r1, r2, r3, r4, r5, r6, lr}")
    a.ins("push {r3, r4, r5, r6, r7, lr}")       # 重放原厂 8B + 第 3 条 ldr r3,[pc,#0x80]
    a.ins("add.w r6, r0, #0xa40")
    a.ldr("r3", 10)
    a.ldr("ip", 6)
    a.ins("bx ip")
    assert a.addr <= 0x100, hex(a.addr)

    # ===== H3：wrap getWidget(0xEDED9606)+cast，0 则用 wlptr 兜底 =====
    a.b.extend(b"\0" * (0x100 - a.addr))
    a.label("h3")
    a.ins("push {r0, r1, r2, r3, r4, r5, r6, lr}")
    a.ins("mov r6, r1")
    a.ins("mov r4, r1")                          # 重放 0x244C7C
    a.ldr("ip", 8)
    a.ins("blx ip")                              # getWidget → r0
    a.ins("mov r5, r0")
    a.ldr("ip", 9)
    a.ins("blx ip")                              # cast → r0
    a.ins("cmp r0, #0")
    a.br(COND_NE, "h3_done")
    a.ldr("r4", 0)
    a.ins("ldr r2, [r4, #4]")                    # armed?
    a.ins("cmp r2, #1")
    a.br(COND_NE, "h3_done")
    a.ins("ldr r0, [r4, #0x0C]")                 # wlptr
    a.ins("cmp r0, #0")
    a.br(COND_EQ, "h3_done")
    a.ins("ldr r2, [r4, #0x10]")
    a.ins("adds r2, #1")
    a.ins("str r2, [r4, #0x10]")
    a.label("h3_done")
    a.ins("mov r1, r0")
    a.ins("str r6, [sp, #16]")                   # r4 槽 := 原 r1
    a.ins("str r1, [sp, #0]")                    # r0 槽 := 结果
    a.ins("pop {r0, r1, r2, r3, r4, r5, r6, lr}")
    a.ldr("ip", 7)
    a.ins("bx ip")
    assert a.addr <= 0x180, hex(a.addr)

    # ===== on() =====
    a.b.extend(b"\0" * (0x180 - a.addr))
    a.label("on")
    a.ins("push {r4, r5, r6, lr}")
    a.ldr("r5", 0)
    a.ldr("r0", 11)
    a.ins("str r0, [r5]")
    a.ins("ldr r1, [r5]")
    a.ins("cmp r1, r0")
    a.br(COND_NE, "on_fail")
    a.addpc("r1", PAYLOAD_OFF)
    a.ldr("r4", 3)
    # 注意：S3 已是缓冲基址（payload_dst 本身），不能再 subs #4——否则 on() 把载荷前移 4B，
    # 而 H0 又指向基址 → 等于又跳过 tag（M-39 复发，M-40）
    a.ins(f"movw r3, #{len(payload)}")
    a.label("on_loop")
    a.ins("ldr r2, [r1], #4")
    a.ins("str r2, [r4], #4")
    a.ins("subs r3, #4")
    a.br(COND_NE, "on_loop")
    a.ins("movs r2, #0")
    a.ins("str r2, [r5, #8]")
    a.ins("str r2, [r5, #0x10]")
    a.ins("str r2, [r5, #0x14]")
    a.ins("str r2, [r5, #0x0C]")
    a.ins("str r2, [r5, #0x18]")                 # H4 命中计数
    a.ins("str r2, [r5, #0x1C]")                 # H5 调用次数（0x244CAE 处）
    a.ins("str r2, [r5, #0x20]")                 # H5 lookup==NULL 次数
    a.ins("str r2, [r5, #0x24]")                 # H5 ring[0]
    a.ins("str r2, [r5, #0x28]")                 # H5 ring[1]
    a.ins("str r2, [r5, #0x2C]")                 # H5 ring[2]
    a.ins("str r2, [r5, #0x30]")                 # H5 ring[3]
    a.ins("str r2, [r5, #0x34]")                 # H5 ring 序号
    a.ins("str r2, [r5, #0x38]")                 # H5 首个事件
    a.ins("str r2, [r5, #0x3C]")                 # H5 首个 NULL 事件
    a.ins("movs r2, #1")
    a.ins("str r2, [r5, #4]")                    # armed=1
    a.ins("movs r0, #3")
    a.ins("pop {r4, r5, r6, pc}")
    a.label("on_fail")
    a.ins("movs r0, #0")
    a.ins("pop {r4, r5, r6, pc}")

    # ===== H4：WL 绘制入口 vt+0x1BC (vu2+0x844D88) —— 第一帧绘制前就做 26px 上移（M-45）=====
    # 按 67 画出来的过渡帧若走这里就能被抬到 41。探针版只保留命中计数。
    a.b.extend(b"\0" * (0x1E0 - a.addr))
    a.label("h4")
    a.ins("push {r0, r1, r2, r3, r4, r5, lr}")
    a.ldr("r4", 0)                               # scratch
    a.ins("ldr r2, [r4, #4]")                    # armed?
    a.ins("cmp r2, #1")
    a.br(COND_NE, "h4_pop")
    a.ins("ldr r1, [r4, #0x18]")                 # H4 命中计数++
    a.ins("adds r1, #1")
    a.ins("str r1, [r4, #0x18]")
    a.ins("cmp r0, #0")
    a.br(COND_EQ, "h4_pop")
    a.bl("shift_wl")                             # 顶==67 → 78 字段 -26
    a.label("h4_pop")
    a.ins("pop {r0, r1, r2, r3, r4, r5, lr}")
    a.b.extend(bytes.fromhex("2de9f043054687b0"))  # 原厂 8B：push.w {r4-r8,sb,lr}; mov r5,r0; sub sp,#0x1c
    a.ldr("ip", 12)
    a.ins("bx ip")
    assert a.addr <= 0x240, hex(a.addr)

    # ===== H5：vu2+0x244CAE（0x244C9C(x,y) 的 setter 路径）——纯探针（不替换指针、不调虚表）=====
    # 原始 12B：blx 0x185E88; mov r4,r0; cbz r0,#0x244CDE; vmov s15,r8
    # 探针：自己调 0x185E88 拿 lookup 结果；把 (r8=x, r6=y) 与是否找到打包进 ring 事件，然后按原语义续跑。
    #   event = (x&0xFFFF)<<16 | (y&0xFFFF) | (bit31 if lookup != NULL)
    #   scratch+0x1C 调用数 / +0x20 NULL 次数 / +0x24..+0x30 ring[4] / +0x34 ring 序号
    #   +0x38 首个事件 / +0x3C 首个 NULL 事件
    a.b.extend(b"\0" * (0x240 - a.addr))
    a.label("h5")
    a.ins("push {r5, lr}")
    a.ins("mov r5, r0")                          # 保存 0x186864 的返回值（handle）
    a.ldr("ip", 9)                               # S9 = 0x185E88（ARM 贴片，偶地址）
    a.ins("blx ip")                              # r0 = lookup 结果
    a.ins("mov r4, r0")                          # r4 = 结果（退出时原语义 mov r4,r0）
    a.ldr("r2", 0)                               # scratch
    a.ins("ldr r1, [r2, #0x1C]")
    a.ins("adds r1, #1")
    a.ins("str r1, [r2, #0x1C]")                 # 调用数++
    a.ins("uxth r1, r8")
    a.ins("lsls r1, r1, #16")
    a.ins("uxth r3, r6")
    a.ins("orrs r1, r3")                         # event = (x<<16)|y
    a.ins("cmp r4, #0")
    a.br(COND_NE, "h5_ok")
    a.ins("ldr r3, [r2, #0x20]")
    a.ins("adds r3, #1")
    a.ins("str r3, [r2, #0x20]")                 # NULL 次数++
    a.ins("ldr r3, [r2, #0x3C]")
    a.ins("cmp r3, #0")
    a.br(COND_NE, "h5_ring")
    a.ins("str r1, [r2, #0x3C]")                 # 首个 NULL 事件
    a.br(0xE, "h5_ring")
    a.label("h5_ok")
    a.ins("movw r3, #0")
    a.ins("movt r3, #0x8000")
    a.ins("orrs r1, r3")                         # bit31 = lookup 非空
    a.label("h5_ring")
    a.ins("ldr r3, [r2, #0x38]")
    a.ins("cmp r3, #0")
    a.br(COND_NE, "h5_ring2")
    a.ins("str r1, [r2, #0x38]")                 # 首个事件（任意）
    a.label("h5_ring2")
    a.ins("ldr r3, [r2, #0x34]")
    a.ins("adds r3, #1")
    a.ins("str r3, [r2, #0x34]")                 # ring 序号++
    a.ins("subs r3, #1")
    a.ins("and r3, r3, #3")
    a.ins("lsls r3, r3, #2")
    a.ins("add r3, r2")
    a.ins("str r1, [r3, #0x24]")                 # ring[idx&3] = event
    # ---- 顶替：lookup 为空（页2）且 armed、wlptr 是 WL 对象 → r0/r4=wlptr，回 0x244CBA 让原代码自己调 vt[0x20](wlptr,&pt) ----
    a.ins("cmp r4, #0")
    a.br(COND_NE, "h5_done")
    a.ins("ldr r3, [r2, #4]")                    # armed?
    a.ins("cmp r3, #1")
    a.br(COND_NE, "h5_done")
    a.ins("ldr r1, [r2, #0x0C]")                 # wlptr
    a.ins("cmp r1, #0")
    a.br(COND_EQ, "h5_done")
    a.ins("ldr r3, [r1]")                        # *(wlptr) = vtable
    a.ldr("ip", 15)                              # S15 = WL vtable（运行时 0x17AA46D0）
    a.ins("cmp r3, ip")
    a.br(COND_NE, "h5_done")
    a.ins("mov r4, r1")                          # r4 = wlptr（原语义 mov r4,r0）
    a.ins("mov r0, r1")                          # r0 = wlptr → 0x244CBA 起继续
    a.ins("pop {r5, lr}")
    a.ins("vmov s15, r8")                        # 重放被覆盖的 vmov s15,r8
    a.ldr("ip", 13)                              # S13 = 0x244CBA
    a.ins("bx ip")
    a.label("h5_done")
    a.ins("mov r0, r4")                          # 恢复 r0 = lookup 结果
    a.ins("pop {r5, lr}")
    a.ins("cmp r0, #0")
    a.br(COND_EQ, "h5_nullret")
    a.ins("vmov s15, r8")                        # 重放被覆盖的 vmov s15,r8
    a.ldr("ip", 13)                              # S13 = 0x244CBA（vmov 之后）
    a.ins("bx ip")
    a.label("h5_nullret")
    a.ldr("ip", 14)                              # S14 = 0x244CDE（原 cbz 目标）
    a.ins("bx ip")
    assert a.addr <= POOL, hex(a.addr)

    # ===== shift_wl：页2 水平仪对象顶边==67 时，把 30 个浮点 y + 48 个 u16 顶/底边全部 -26 =====
    # 对象几何与原生页3 只差这 78 个字段（wl_cap2/cap3 实测差分），整体 -26 后 = 原生位置 41..387。
    # 在 setAngle 入口(this=r0)调用，每帧都会来；顶边变 41 后不再触发；切页重建的新对象顶=67 → 自动再补一次。
    a.b.extend(b"\0" * (SHIFT_OFF - a.addr))
    a.label("shift_wl")
    a.ins("ldrh r2, [r0, #0xA2]")                # LTRB.top（第一份）
    a.ins("cmp r2, #67")
    a.br(COND_NE, "sh_ret")
    a.ins("movw r1, #0x0000")
    a.ins("movt r1, #0x41D0")                    # 26.0f = 0x41D00000
    a.ins("vmov s1, r1")
    a.adr("r1", "tbl_f")
    a.ins("movs r2, #30")
    a.label("sh_f")
    a.ins("ldrh r3, [r1]")
    a.ins("adds r1, #2")
    a.ins("adds r4, r0, r3")
    a.ins("vldr s0, [r4]")
    a.ins("vsub.f32 s0, s0, s1")
    a.ins("vstr s0, [r4]")
    a.ins("subs r2, #1")
    a.br(COND_NE, "sh_f")
    a.adr("r1", "tbl_u")
    a.ins("movs r2, #48")
    a.label("sh_u")
    a.ins("ldrh r3, [r1]")
    a.ins("adds r1, #2")
    a.ins("adds r4, r0, r3")
    a.ins("ldrh r5, [r4]")
    a.ins("subs r5, #26")
    a.ins("strh r5, [r4]")
    a.ins("subs r2, #1")
    a.br(COND_NE, "sh_u")
    a.label("sh_ret")
    a.ins("bx lr")
    while a.addr % 4:
        a.b.append(0)
    a.label("tbl_f")
    a.b.extend(b"".join(struct.pack("<H", o) for o in SHIFT_FLOAT_Y))
    a.label("tbl_u")
    a.b.extend(b"".join(struct.pack("<H", o) for o in SHIFT_U16_T))
    assert a.addr <= PAYLOAD_OFF, hex(a.addr)
    a.resolve()

    code = bytearray(PAYLOAD_OFF + len(payload))
    code[:len(a.b)] = a.b
    for i, (val, lib, is_code) in enumerate(pool):
        struct.pack_into("<I", code, POOL + i * 4, val | (1 if is_code else 0))
    code[PAYLOAD_OFF:PAYLOAD_OFF + len(payload)] = payload
    return code, pool, a


def main() -> int:
    uxc, libobj, vu2 = UXC.read_bytes(), LIBOBJ.read_bytes(), VU2.read_bytes()
    payload, off = build_payload(uxc)
    print(f"[载荷] {len(payload)} B = 4 tag + {len(payload)-4} 记录（slot 0x2A @file 0x{off:X}）")
    rec_p = payload[4:]
    assert struct.unpack_from("<I", rec_p, 0x20F)[0] == 0x70B9EA19
    assert struct.unpack_from("<I", rec_p, 0x42C)[0] == 0x94C9CEA8
    print("       [自检] 0x20F=0x70B9EA19 直方图 / 0x42C=0x94C9CEA8 水平仪 OK")

    code, pool, asm_obj = build_code(payload)

    h0 = libobj[HOOK0_OFF:HOOK0_OFF + HOOK0_LEN]
    h1 = vu2[HOOK1_OFF:HOOK1_OFF + HOOK1_LEN]
    h2 = vu2[HOOK2_OFF:HOOK2_OFF + HOOK2_LEN]
    h3 = vu2[HOOK3_OFF:HOOK3_OFF + HOOK3_LEN]
    h4b = vu2[HOOK4_OFF:HOOK4_OFF + HOOK4_LEN]
    h5b = vu2[HOOK5_OFF:HOOK5_OFF + HOOK5_LEN]
    for nm, h, off_, lib in ((("H0"), h0, HOOK0_OFF, "libObj"), ("H1", h1, HOOK1_OFF, "vu2"),
                             ("H2", h2, HOOK2_OFF, "vu2"), ("H3", h3, HOOK3_OFF, "vu2"),
                             ("H4", h4b, HOOK4_OFF, "vu2"), ("H5", h5b, HOOK5_OFF, "vu2")):
        print(f"[{nm}] {lib}+0x{off_:X} 原厂 {h.hex()}")
        for i in md.disasm(h, off_):
            print(f"      0x{i.address:06X} {i.bytes.hex():<10} {i.mnemonic:<9} {i.op_str}")
    assert h1.hex() == "2de9f04f2ded048b"
    assert h4b.hex() == "2de9f043054687b0", h4b.hex()
    assert h5b.hex() == "41f7ece8044698b107ee908a", h5b.hex()
    assert md_arm.disasm(vu2[VENEER_GW:VENEER_GW + 4], VENEER_GW).__next__().mnemonic == "add"
    assert md_arm.disasm(vu2[VENEER_CAST:VENEER_CAST + 4], VENEER_CAST).__next__().mnemonic == "add"

    # 模板：H0/H5 target%4==2 → fixup6 12B；H1..H4 target%4==0 → JMP4+entry fixup4
    t0 = bytes.fromhex("dff804f0") + b"\x00\xbf" + struct.pack("<I", asm_obj.labels["h0"] + 1) + b"\x00\x00"
    t1 = bytes.fromhex("dff800f0") + struct.pack("<I", asm_obj.labels["h1"] + 1)
    t2 = bytes.fromhex("dff800f0") + struct.pack("<I", asm_obj.labels["h2"] + 1)
    t3 = bytes.fromhex("dff800f0") + struct.pack("<I", asm_obj.labels["h3"] + 1) + b"\x00\xbf"
    t4 = bytes.fromhex("dff800f0") + struct.pack("<I", asm_obj.labels["h4"] + 1)
    t5 = bytes.fromhex("dff804f0") + b"\x00\xbf" + struct.pack("<I", asm_obj.labels["h5"] + 1) + b"\x00\x00"
    hooks = [
        dict(name="H0", target=LIBOBJ_REF + HOOK0_OFF, patch=12, fixup=6, original=h0, template=t0),
        dict(name="H1", target=VU2_REF + HOOK1_OFF, patch=8, fixup=4, original=h1, template=t1),
        dict(name="H2", target=VU2_REF + HOOK2_OFF, patch=8, fixup=4, original=h2, template=t2),
        dict(name="H3", target=VU2_REF + HOOK3_OFF, patch=10, fixup=4, original=h3, template=t3),
        dict(name="H4", target=VU2_REF + HOOK4_OFF, patch=8, fixup=4, original=h4b, template=t4),
        dict(name="H5", target=VU2_REF + HOOK5_OFF, patch=12, fixup=6, original=h5b, template=t5),
    ]
    for h in hooks:
        assert len(h["template"]) == h["patch"], (h["name"], len(h["template"]), h["patch"])
        ent, = struct.unpack_from("<I", h["template"], h["fixup"])
        assert ent & 1 == 1 and ent - 1 < len(code)
        ins = next(md.disasm(h["template"][:4], h["target"]))
        imm = int(ins.op_str.split("#")[-1].rstrip("]"), 0)
        got = ((h["target"] + 4) & ~3) + imm
        assert got == h["target"] + h["fixup"], (h["name"], hex(got), hex(h["target"]))
        print(f"[{h['name']}] target 0x{h['target']:08X} patch={h['patch']} fixup={h['fixup']} "
              f"entry code+0x{ent-1:X} 跳板取字 0x{got:X}=target+{h['fixup']} OK")

    bad = 0
    for ins in md.disasm(bytes(code[:POOL]), 0):
        if ins.mnemonic in ("ldr", "ldr.w") and "[pc," in ins.op_str:
            imm = int(ins.op_str.split("#")[-1].rstrip("]"), 0)
            tgt = ((ins.address + 4) & ~3) + imm
            if not (POOL <= tgt < POOL + len(pool) * 4):
                print(f"  [异常] ldr @0x{ins.address:03X} -> 0x{tgt:03X}"); bad += 1
    assert bad == 0

    header = struct.pack("<III32s6I", smod.SMOD_MAGIC, 2, smod.FLAG_RELOC | smod.FLAG_AUTO_ON,
                         "水平仪同显".encode("utf-8").ljust(32, b"\0"), len(code), fnv1a32(bytes(code)),
                         0, asm_obj.labels["on"] + 1, asm_obj.labels["on"] + 1, len(hooks))
    hook_blob = b"".join(
        struct.pack("<IBB2s16s16s", h["target"], h["patch"], h["fixup"], b"\0\0",
                    h["original"].ljust(16, b"\0"), h["template"].ljust(16, b"\0")) for h in hooks)
    relocs = [(POOL + i * 4, lib) for i, (v, lib, c) in enumerate(pool) if lib is not None]
    rlc = bytearray(struct.pack("<IHH", smod.RELOC_MAGIC, len(LIB_RANGES), len(relocs)))
    for name, lo, hi in LIB_RANGES:
        rlc += struct.pack("<II24s", lo, hi, name.encode().ljust(24, b"\0"))
    for off_, lib in relocs:
        rlc += struct.pack("<I", (lib << 24) | off_)
    rlc += struct.pack("<I", fnv1a32(bytes(rlc)))

    blob = header + hook_blob + bytes(code) + bytes(rlc)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_bytes(blob)
    print(f"\n[生成] {OUT}")
    print(f"       {len(blob)} B sha256 {hashlib.sha256(blob).hexdigest()}")
    print(f"       code {len(code)} B  payload@code+0x{PAYLOAD_OFF:X}({len(payload)} B)  "
          f"RLC1 {len(rlc)} B ({len(relocs)} relocs)")
    info = smod.validate_payload(str(OUT), blob)
    print(f"[校验] smod OK name={info['name']!r} code={info['code_size']} hooks={len(info['hooks'])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())