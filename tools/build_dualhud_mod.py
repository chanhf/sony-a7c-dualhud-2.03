#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""DualHud.mod 构建器 —— A7C (ILCE-7C FW2.03) 直方图+水平仪同屏，SMOD v2 模块。

思路来源与约束
-------------
* 容器格式：a7c-adapter/smod.py（SMOD v2 / Hook 40B / RLC1），本机可跑样例 MenuTouchFull.mod
* 载荷算法：上游 1219864497a-tech/A7R3A-expanded-menu tools/gen_dual_hud_payload.py
* 接入点：本项目 A-28/A-29（libObj+0x5E979A 页3 记录构造，[r0]=记录指针）
* 门控点：本项目 A-23（vu2+0x1B5FA8 内 (mode!=5) → setHistogram）

两个钩子都**先重放被打掉的指令再跳回原位**，原生行为逐字节等价；
功能由便签里的 flags 控制，flags=0 时模块只计数、零行为改变。

用法:
  python build_dualhud_mod.py                # 构建 + 自检（flags 默认 0）
  python build_dualhud_mod.py --flags 4      # 烘焙默认 flags
"""
from __future__ import annotations

import argparse
import hashlib
import struct
import sys
from pathlib import Path

FW = Path(r"D:\fw203\level_histo\a7c-dualhud\fw")
UXC = FW / "viewStlrec.uxc"
LIBOBJ = FW / "libObj.so"
VU2 = FW / "viewUnified2.so"
OUT_DIR = Path(r"D:\fw203\level_histo\a7c-dualhud\build")
OUT = OUT_DIR / "DualHud.mod"
ADAPTER = Path(r"C:\Users\ccchf\WorkBuddy\2026-12-14-00-37-53\a7c-adapter")
sys.path.insert(0, str(ADAPTER))
import smod  # noqa: E402

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB  # noqa: E402
from keystone import Ks, KS_ARCH_ARM, KS_MODE_THUMB  # noqa: E402

LIB_RANGES = [
    ("libObj.so", 0x05D00000, 0x07190000),
    ("viewUnified2.so", 0x155E6000, 0x16385000),
]
LIBOBJ_REF, VU2_REF = 0x05D00000, 0x155E6000

HOOK0_OFF, HOOK0_LEN = 0x5E979A, 12      # libObj 页3 记录构造点
HOOK1_OFF, HOOK1_LEN = 0x1B5FC8, 12      # vu2 (mode!=5) 门控
CTOR_OFF = 0x610648                      # RecordPtr Ctor(dst,id)
RESUME0 = 0x5E97A6                       # H0 之后：bl 0x8611A2 拷贝构造
RESUME1 = 0x1B5FD4                       # H1 之后：b 0x1B5FD8（未被打掉的指令）

SCRATCH = 0x1468C00                      # libObj bss 尾便签 64 B
PAYLOAD_DST = 0x1468000                  # libObj bss 尾载荷 2852 B
RES_ID_LEVEL_CENTER = 0x02008029
TAG_LEVEL_RECORD = 0x7E008029
WID_HIST_SRC_MASTER = 0xD1073927
WID_NEW_MASTER = 0xD1153927
MAGIC = 0x44554844                       # 'DHUD'

POOL = 0x200
PAYLOAD_OFF = 0x300

ks = Ks(KS_ARCH_ARM, KS_MODE_THUMB)
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
COND_EQ, COND_NE = 0x0, 0x1


def fnv1a32(data: bytes) -> int:
    v = 0x811C9DC5
    for b in data:
        v = ((v ^ b) * 0x01000193) & 0xFFFFFFFF
    return v


class Asm:
    """顺序汇编 + 延迟解析 ldr 池偏移 / 分支偏移。"""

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
        self.b.extend(b"\x00\x00\x00\x00")   # 预留 4 B（add.w 为 32 位指令）
        self.fix.append(("addpc", at, reg, target_off))
        return at

    def br(self, cond: int, label: str) -> int:
        at = self.addr
        self.b.extend(b"\x00\xbf")
        self.fix.append(("br", at, cond, label))
        return at

    def jmp(self, label: str) -> int:
        return self.br(0xE, label)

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
                # keystone 把 `add rX, pc, #N` 的 N 当绝对目标，自己减去对齐后的 PC
                enc, _ = ks.asm(f"add {a}, pc, #{b}", at)
                assert enc and len(enc) == 4, f"addpc 失败 @0x{at:X} {enc}"
                ins = next(Cs(CS_ARCH_ARM, CS_MODE_THUMB).disasm(bytes(enc), at))
                imm = int(ins.op_str.split("#")[-1].rstrip("]"), 0)
                got = ((at + 4) & ~3) + imm
                assert got == b, f"add pc 落点 0x{got:X} != 0x{b:X}"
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


# ---------------- 载荷 ----------------
def extract(uxc: bytes, slot: int) -> tuple[bytes, int]:
    assert uxc[:4] == b"uxc\x07"
    rec_base = 0x10 + uxc[0x0C] * 2 + 6
    val = struct.unpack_from("<H", uxc, 0x10 + slot * 2)[0]
    off = rec_base + val * 4
    total = struct.unpack_from("<I", uxc, off + 0x20)[0]
    return uxc[off:off + total], off


def parse(rec: bytes):
    tbl = struct.unpack_from("<I", rec, 0x18)[0]
    w_end = struct.unpack_from("<I", rec, 0x1C)[0]
    r_len = struct.unpack_from("<I", rec, 0x20)[0]
    cnt = rec[tbl]
    offs = list(struct.unpack_from(f"<{cnt}H", rec, tbl + 1))
    starts = [tbl + o for o in offs] + [w_end]
    ws = [rec[starts[i]:starts[i + 1]] for i in range(cnt)]
    return tbl, w_end, r_len, cnt, offs, ws, rec[w_end:r_len]


def build_payload(uxc: bytes):
    rec_l, off_l = extract(uxc, 0x29)
    rec_h, off_h = extract(uxc, 0x2A)
    tbl, w_end, r_len, cnt, offs, ws_l, tail = parse(rec_l)
    ws_h = parse(rec_h)[5]
    src = [w for w in ws_h if len(w) == 60 and struct.unpack_from("<I", w, 4)[0] == WID_HIST_SRC_MASTER]
    assert len(src) == 1
    cloned = bytearray(src[0])
    struct.pack_into("<I", cloned, 4, WID_NEW_MASTER)
    assert not any(len(w) >= 8 and struct.unpack_from("<I", w, 4)[0] == WID_NEW_MASTER for w in ws_l)
    ws_new = ws_l + [bytes(cloned)]
    hdr = bytearray(rec_l[:tbl])
    pos = 1 + len(ws_new) * 2
    new_offs, body = [], bytearray()
    for w in ws_new:
        new_offs.append(pos)
        body.extend(w)
        pos += len(w)
    new_w_end = tbl + pos
    new_r_len = new_w_end + len(tail)
    struct.pack_into("<III", hdr, 0x1C, new_w_end, new_r_len, new_r_len)
    rec_new = bytes(hdr) + bytes([len(ws_new)]) + struct.pack(f"<{len(ws_new)}H", *new_offs) + bytes(body) + tail
    blob = struct.pack("<I", TAG_LEVEL_RECORD) + rec_new
    blob += b"\0" * ((-len(blob)) % 4)
    return blob, dict(rec_l_len=len(rec_l), rec_new_len=len(rec_new), cnt_old=cnt,
                      cnt_new=len(ws_new), w_end=new_w_end, r_len=new_r_len,
                      tail=len(tail), payload=len(blob), off_l=off_l, off_h=off_h)


# ---------------- 代码 ----------------
def build_code(payload: bytes, default_flags: int):
    pool = [
        (LIBOBJ_REF + CTOR_OFF, 0, True),       # S0 Ctor
        (LIBOBJ_REF + SCRATCH, 0, False),       # S1 便签
        (RES_ID_LEVEL_CENTER, None, False),     # S2 常量
        (LIBOBJ_REF + PAYLOAD_DST, 0, False),   # S3 载荷
        (LIBOBJ_REF + RESUME0, 0, True),        # S4 H0 回跳
        (VU2_REF + RESUME1, 1, True),           # S5 H1 回跳
        (MAGIC, None, False),                   # S6 magic
    ]
    a = Asm()

    # ===== H0：页3 记录构造点 =====
    a.label("h0")
    a.ins("push {r4, r5, r6, lr}")
    a.ins("mov r4, r1")                     # 保存 id
    a.ldr("r3", 0)
    a.ins("blx r3")                          # 原厂 Ctor(dst,id)
    a.ldr("r5", 1)
    a.ins("ldr r2, [r5, #4]")               # 调用计数++
    a.ins("adds r2, #1")
    a.ins("str r2, [r5, #4]")
    a.ldr("r1", 2)
    a.ins("cmp r4, r1")
    a.br(COND_NE, "h0_skip")
    a.ins("ldr r1, [r5, #0]")               # armed?
    a.ins("cmp r1, #1")
    a.br(COND_NE, "h0_skip")
    a.ldr("r1", 3)
    a.ins("str r1, [r0]")                   # *** 换记录指针 ***
    a.ins("ldr r2, [r5, #8]")
    a.ins("adds r2, #1")
    a.ins("str r2, [r5, #8]")
    a.label("h0_skip")
    a.ins("add.w r1, r7, #0x20")            # 重放 0x5E979E
    a.ins("add.w r0, r7, #0x28")            # 重放 0x5E97A2
    a.ins("pop {r4, r5, r6, lr}")
    a.ldr("r3", 4)
    a.ins("bx r3")
    assert a.addr <= 0x080, hex(a.addr)

    # ===== H1：vu2 (mode!=5) 门控 =====
    a.b.extend(b"\0" * (0x080 - a.addr))
    a.label("h1")
    a.ins("push {r2, r3, r4, lr}")
    a.ldr("r3", 1)
    a.ins("str r0, [r3, #0x18]")            # 记录最近一次 mode
    a.ins("ldr r2, [r3, #0x10]")            # flags
    a.ins("ands r2, r2, #0xc")
    a.br(COND_EQ, "h1_pass")
    a.ins("cmp r2, #4")
    a.br(COND_EQ, "h1_f0")
    a.ins("cmp r2, #8")
    a.br(COND_EQ, "h1_f1")
    a.label("h1_pass")
    a.ins("sub.w ip, r0, #5")
    a.ins("rsbs.w r1, ip, #0")
    a.ins("adc.w r1, r1, ip")
    a.jmp("h1_done")
    a.label("h1_f0")
    a.ins("movs r1, #0")
    a.jmp("h1_done")
    a.label("h1_f1")
    a.ins("movs r1, #1")
    a.label("h1_done")
    a.ins("ldr r2, [r3, #4]")
    a.ins("adds r2, #1")
    a.ins("str r2, [r3, #4]")
    a.ins("pop {r2, r3, r4, lr}")
    a.ldr("r3", 5)
    a.ins("bx r3")
    assert a.addr <= 0x100, hex(a.addr)

    # ===== on() =====
    a.b.extend(b"\0" * (0x100 - a.addr))
    a.label("on")
    a.ins("push {r4, r5, r6, lr}")
    a.ldr("r5", 1)
    a.ldr("r0", 3)
    a.ldr("r1", 6)
    a.ins("str r1, [r0]")                   # 探针：写 magic
    a.ins("ldr r2, [r0]")
    a.ins("cmp r2, r1")
    a.br(COND_NE, "on_fail")
    a.addpc("r1", PAYLOAD_OFF)              # src = code+0x300
    a.ins("mov r4, r0")                     # dst = 载荷区
    a.ins(f"movw r3, #{len(payload)}")
    a.label("on_loop")
    a.ins("ldr r2, [r1], #4")
    a.ins("str r2, [r4], #4")
    a.ins("subs r3, #4")
    a.br(COND_NE, "on_loop")
    a.ins(f"movw r1, #{default_flags}")
    a.ins("str r1, [r5, #0x10]")
    a.ins(f"movw r1, #{len(payload)}")
    a.ins("str r1, [r5, #0xC]")
    a.ins("movs r0, #3")
    a.ins("pop {r4, r5, r6, pc}")
    a.label("on_fail")
    a.ins("movs r0, #0")
    a.ins("pop {r4, r5, r6, pc}")
    assert a.addr <= POOL, hex(a.addr)
    a.resolve()

    code = bytearray(POOL + len(pool) * 4 + (PAYLOAD_OFF - POOL - len(pool) * 4) + len(payload))
    code[:len(a.b)] = a.b
    for i, (val, lib, is_code) in enumerate(pool):
        struct.pack_into("<I", code, POOL + i * 4, val | (1 if is_code else 0))
    code[PAYLOAD_OFF:PAYLOAD_OFF + len(payload)] = payload
    return code, pool, a


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--flags", type=lambda s: int(s, 0), default=0)
    ap.add_argument("--out", type=Path, default=OUT)
    args = ap.parse_args()

    uxc, libobj, vu2 = UXC.read_bytes(), LIBOBJ.read_bytes(), VU2.read_bytes()
    print(f"[fw] viewStlrec.uxc {len(uxc)} B sha256 {hashlib.sha256(uxc).hexdigest()[:16]}")
    print(f"[fw] libObj.so {len(libobj)} B  viewUnified2.so {len(vu2)} B")

    payload, pi = build_payload(uxc)
    print(f"\n[载荷] {pi['payload']} B = 4 tag + {pi['rec_new_len']} 记录 + 补齐")
    print(f"       记录 {pi['rec_l_len']} -> {pi['rec_new_len']} (+{pi['rec_new_len']-pi['rec_l_len']})"
          f"  widget {pi['cnt_old']} -> {pi['cnt_new']}  w_end=0x{pi['w_end']:X} r_len=0x{pi['r_len']:X}"
          f"  tail={pi['tail']}")
    tbl, w_end, r_len, cnt, offs, ws, tail = parse(payload[4:4 + pi['rec_new_len']])
    assert r_len == pi['rec_new_len'] and cnt == pi['cnt_new'] and len(tail) == pi['tail']
    assert struct.unpack_from("<I", ws[-1], 4)[0] == WID_NEW_MASTER
    assert offs == sorted(offs)
    print(f"       [自检] 重解析 OK 末块 +4={WID_NEW_MASTER:#010x} 偏移单调 OK")

    code, pool, asm_obj = build_code(payload, args.flags)

    h0 = libobj[HOOK0_OFF:HOOK0_OFF + HOOK0_LEN]
    h1 = vu2[HOOK1_OFF:HOOK1_OFF + HOOK1_LEN]
    print(f"\n[H0] libObj+0x{HOOK0_OFF:X} 原厂 {h0.hex()}")
    for i in md.disasm(h0, HOOK0_OFF):
        print(f"      0x{i.address:06X} {i.bytes.hex():<10} {i.mnemonic:<9} {i.op_str}")
    print(f"[H1] vu2+0x{HOOK1_OFF:X} 原厂 {h1.hex()}")
    for i in md.disasm(h1, HOOK1_OFF):
        print(f"      0x{i.address:06X} {i.bytes.hex():<10} {i.mnemonic:<9} {i.op_str}")

    hooks = [
        dict(name="H0", target=LIBOBJ_REF + HOOK0_OFF, patch=12, fixup=6, original=h0,
             entry=asm_obj.labels["h0"] + 1,
             # target%4==2：基址 Align4(A+4)=A+2，imm=4 → 取 A+6 处的 entry
             template=bytes.fromhex("dff804f0") + b"\x00\xbf" +
                      struct.pack("<I", asm_obj.labels["h0"] + 1) + b"\x00\x00"),
        dict(name="H1", target=VU2_REF + HOOK1_OFF, patch=12, fixup=8, original=h1,
             entry=asm_obj.labels["h1"] + 1,
             # target%4==0：基址 A+4，imm=4 → 取 A+8 处的 entry
             template=bytes.fromhex("dff804f0") + b"\x00\xbf\x00\xbf" +
                      struct.pack("<I", asm_obj.labels["h1"] + 1)),
    ]
    for h in hooks:
        assert len(h["template"]) == 12
        assert struct.unpack_from("<I", h["template"], h["fixup"])[0] == h["entry"]
        assert h["entry"] & 1 == 1 and h["entry"] - 1 < len(code)
        # 用 capstone 在真实链接地址上验证跳板确实取到 entry 槽
        patch_bytes = h["template"]
        ins = next(md.disasm(patch_bytes[:4], h["target"]))
        assert ins.mnemonic in ("ldr", "ldr.w") and "pc" in ins.op_str, ins.mnemonic
        imm = int(ins.op_str.split("#")[-1].rstrip("]"), 0)
        got = ((h["target"] + 4) & ~3) + imm
        assert got == h["target"] + h["fixup"], \
            f"{h['name']} 跳板落点 0x{got:X} != entry 槽 0x{h['target'] + h['fixup']:X}"
        print(f"[{h['name']}] target 0x{h['target']:08X} patch={h['patch']} fixup={h['fixup']} "
              f"entry code+0x{h['entry']-1:X} 跳板取字 0x{got:X}(=target+{h['fixup']}) OK")

    print("\n[池]")
    for i, (val, lib, is_code) in enumerate(pool):
        print(f"  S{i} code+0x{POOL+i*4:03X} 0x{val | (1 if is_code else 0):08X} "
              f"{('lib%d' % lib) if lib is not None else '常量':<6} {'代码指针' if is_code else '数据'}")

    bad = 0
    for ins in md.disasm(bytes(code[:PAYLOAD_OFF]), 0):
        if ins.mnemonic in ("ldr", "ldr.w") and "[pc," in ins.op_str:
            imm = int(ins.op_str.split("#")[-1].rstrip("]"), 0)
            tgt = ((ins.address + 4) & ~3) + imm
            if not (POOL <= tgt < POOL + len(pool) * 4):
                print(f"  [异常] ldr @0x{ins.address:03X} -> 0x{tgt:03X}")
                bad += 1
    assert bad == 0

    header = struct.pack("<III32s6I", smod.SMOD_MAGIC, 2, smod.FLAG_RELOC,
                         b"Dual HUD 2.03".ljust(32, b"\0"), len(code), fnv1a32(bytes(code)),
                         0, asm_obj.labels["on"] + 1, asm_obj.labels["on"] + 1, len(hooks))
    hook_blob = b"".join(
        struct.pack("<IBB2s16s16s", h["target"], h["patch"], h["fixup"], b"\0\0",
                    h["original"].ljust(16, b"\0"), h["template"].ljust(16, b"\0")) for h in hooks)
    relocs = [(POOL + i * 4, lib) for i, (v, lib, c) in enumerate(pool) if lib is not None]
    rlc = bytearray(struct.pack("<IHH", smod.RELOC_MAGIC, len(LIB_RANGES), len(relocs)))
    for name, lo, hi in LIB_RANGES:
        rlc += struct.pack("<II24s", lo, hi, name.encode().ljust(24, b"\0"))
    for off, lib in relocs:
        rlc += struct.pack("<I", (lib << 24) | off)
    rlc += struct.pack("<I", fnv1a32(bytes(rlc)))

    blob = header + hook_blob + bytes(code) + bytes(rlc)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_bytes(blob)
    print(f"\n[生成] {args.out}")
    print(f"       {len(blob)} B sha256 {hashlib.sha256(blob).hexdigest()}")
    print(f"       code {len(code)} B  payload@code+0x{PAYLOAD_OFF:X}({len(payload)} B)  "
          f"RLC1 {len(rlc)} B ({len(relocs)} relocs)")

    info = smod.validate_payload(str(args.out), blob)
    print(f"[校验] smod OK name={info['name']!r} code={info['code_size']} hooks={len(info['hooks'])} "
          f"relocs={len(info['rlc']['relocations'])}")

    print("\n[重定位仿真]")
    for base_obj, base_vu2 in ((0x62A2000, 0x1F000000), (0x63BD000, 0x20A40000)):
        for i, (val, lib, is_code) in enumerate(pool):
            if lib is None:
                continue
            off = val - LIB_RANGES[lib][1]
            span = LIB_RANGES[lib][2] - LIB_RANGES[lib][1]
            fsize = len(libobj) if lib == 0 else len(vu2)
            assert 0 <= off < span, f"S{i} off 超出链接区间 0x{off:X}"
            tag = "bss" if off >= fsize else "file"
            print(f"  S{i} off=0x{off:07X} ({tag}) 落 0x"
                  f"{(base_obj if lib == 0 else base_vu2) + off + (1 if is_code else 0):08X}")
        print(f"  libObj=0x{base_obj:X} vu2=0x{base_vu2:X} -> "
              f"H0 0x{base_obj + HOOK0_OFF:X}  H1 0x{base_vu2 + HOOK1_OFF:X}  "
              f"便签 0x{base_obj + SCRATCH:X}  载荷 0x{base_obj + PAYLOAD_DST:X}  OK")

    for lo, hi, title in ((0, 0x100, "code[0x000:0x100] 钩子"), (0x100, 0x150, "code[0x100:0x150] on()")):
        print(f"\n[{title}]")
        for i in md.disasm(bytes(code[lo:hi]), lo):
            print(f"  0x{i.address:03X}  {i.bytes.hex():<10} {i.mnemonic:<9} {i.op_str}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())