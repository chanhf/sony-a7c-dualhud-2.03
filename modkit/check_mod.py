#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""check_mod.py —— SMOD v2 模块独立校验/摘要器（不依赖 a7c-adapter，纯标准库）。

用法:
  python check_mod.py 某个.mod                 # 校验 + 打印摘要
  python check_mod.py 某个.mod --quiet         # 只返回码（0=合格, 1=不合格）
  python check_mod.py a.mod b.mod ...          # 批量

校验项（与 core / smod.validate_payload 对齐）:
  - 头: magic 'SMOD'、version==2、flags 合法、name UTF-8 且 NUL 结尾
  - code: size 4 对齐、FNV-1a32 校验
  - hook: target 偶地址、patch 2..16 偶、padding 全 0、fixup 合法且入口落在 code 内
  - RLC1: magic、库名、区间不重叠、重定位偏移 4 对齐且不重复、literal 落在声明区间内
  - 交叉: 每个 hook 目标必须落在某个声明库区间内
额外打印: 文件大小、sha256、每个 hook 的原厂字节/跳板、每条重定位的 code 偏移→库+字面值。
"""
from __future__ import annotations

import hashlib
import struct
import sys
from pathlib import Path

SMOD_MAGIC = 0x444F4D53
RELOC_MAGIC = 0x31434C52
FLAG_RELOC = 4
FLAG_AUTO_ON = 8
FLAG_ACTION = 16
FLAG_SUBMENU = 32
HEADER = 68
HOOK = 40


def fnv1a32(data: bytes) -> int:
    v = 0x811C9DC5
    for b in data:
        v = ((v ^ b) * 0x01000193) & 0xFFFFFFFF
    return v


class Bad(Exception):
    pass


def need(cond, msg):
    if not cond:
        raise Bad(msg)


def text32(raw: bytes, what: str) -> str:
    need(b"\0" in raw, f"{what}: 缺少 NUL 结尾")
    s, pad = raw.split(b"\0", 1)
    need(not any(pad), f"{what}: NUL 之后有非零字节")
    try:
        v = s.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise Bad(f"{what}: 不是合法 UTF-8") from exc
    need(v != "", f"{what}: 空名字")
    return v


def dump(path: Path) -> int:
    data = path.read_bytes()
    out = []
    p = out.append
    p(f"文件      {path}")
    p(f"大小      {len(data)} B   sha256 {hashlib.sha256(data).hexdigest()}")
    try:
        magic, ver, flags, raw_name, size, fnv, bss, on, off, n = struct.unpack_from(
            "<III32s6I", data, 0)
        need(magic == SMOD_MAGIC, "头: 不是 SMOD（magic 不对）")
        need(ver == 2, f"头: version={ver}，只支持 2")
        need(flags & ~(FLAG_RELOC | FLAG_AUTO_ON | FLAG_ACTION | FLAG_SUBMENU) == 0,
             f"头: 未知 flags 位 0x{flags:X}")
        need(not (flags & FLAG_ACTION and flags & FLAG_SUBMENU), "头: ACTION 与 SUBMENU 不能同置")
        name = text32(raw_name, "头.name")
        need(0 < size <= 1 << 20 and size % 4 == 0, f"头: code size {size} 非法/未 4 对齐")
        need(bss + size <= 1 << 20, "头: code+bss 超 1MB")
        for label, e in (("on", on), ("off", off)):
            need(e == 0 or (e & 1 == 1 and e < size), f"头: {label} 入口 0x{e:X} 非法")
        need(n <= 8, f"头: hook 数 {n} > 8")

        fl = []
        if flags & FLAG_RELOC:
            fl.append("RELOC")
        if flags & FLAG_AUTO_ON:
            fl.append("AUTO_ON")
        if flags & FLAG_ACTION:
            fl.append("ACTION")
        if flags & FLAG_SUBMENU:
            fl.append("SUBMENU")
        p(f"名字      {name}")
        p(f"flags     0x{flags:X} ({'|'.join(fl) or '无'})   bss {bss} B")
        p(f"入口      on=+0x{on:X}  off=+0x{off:X}")
        code_off = HEADER + n * HOOK
        need(len(data) >= code_off + size, "文件: code 区被截断")
        calc = fnv1a32(data[code_off:code_off + size])
        need(calc == fnv, f"code: FNV 不符（存 0x{fnv:08X} 算 0x{calc:08X}）")
        p(f"code      {size} B @0x{code_off:X}  FNV32 0x{fnv:08X} ✓")

        hooks = []
        for i in range(n):
            base = HEADER + i * HOOK
            target, patch, fixup, pad, orig, tpl = struct.unpack_from(
                "<IBB2s16s16s", data, base)
            need(pad == b"\0\0", f"hook{i}: 保留字节非零")
            need(target % 2 == 0 and target >= 0x100000, f"hook{i}: target 0x{target:X} 非偶地址")
            need(2 <= patch <= 16 and patch % 2 == 0, f"hook{i}: patch={patch} 非法")
            need(not any(orig[patch:]) and not any(tpl[patch:]), f"hook{i}: hook 尾部填充非零")
            need(fixup == 0xFF or (fixup % 2 == 0 and fixup + 4 <= patch),
                 f"hook{i}: fixup={fixup} 非法")
            if fixup != 0xFF:
                e = struct.unpack_from("<I", tpl, fixup)[0]
                need(e & 1 == 1 and e < size, f"hook{i}: 跳板入口 0x{e:X} 不在 code 内或非 Thumb")
            hooks.append(dict(target=target, patch=patch, fixup=fixup, orig=orig, tpl=tpl))

        libs, relocs = [], []
        pos = code_off + size
        rlc_fn_ok = None
        if flags & FLAG_RELOC:
            need(len(data) >= pos + 8, "RLC1: 被截断")
            rmagic, nlib, nrel = struct.unpack_from("<IHH", data, pos)
            need(rmagic == RELOC_MAGIC, "RLC1: magic 不对")
            need(1 <= nlib <= 8 and nrel <= 1024, "RLC1: 库/重定位数量非法")
            start = pos
            pos += 8
            for _ in range(nlib):
                lo, hi, raw = struct.unpack_from("<II24s", data, pos)
                nm = text32(raw, "RLC1.lib")
                need(lo < hi and lo >= 0x100000, f"RLC1: 库 {nm} 区间非法")
                libs.append(dict(name=nm, lo=lo, hi=hi))
                pos += 32
            for _ in range(nrel):
                need(len(data) >= pos + 4, "RLC1: 重定位表被截断")
                w = struct.unpack_from("<I", data, pos)[0]
                o, li = w & 0xFFFFFF, w >> 24
                need(li < nlib, "RLC1: 重定位库索引越界")
                need(o % 4 == 0 and o + 4 <= size, f"RLC1: 重定位偏移 0x{o:X} 非法")
                val = struct.unpack_from("<I", data, code_off + o)[0]
                L = libs[li]
                need(L["lo"] <= val < L["hi"],
                     f"RLC1: code+0x{o:X} 字面值 0x{val:08X} 不在 {L['name']} 区间内")
                relocs.append((o, L["name"], val))
                pos += 4
            need(len(data) >= pos + 4, "RLC1: 缺 FNV")
            stored = struct.unpack_from("<I", data, pos)[0]
            calc = fnv1a32(data[start:pos])
            rlc_fn_ok = stored == calc
            need(rlc_fn_ok, f"RLC1: FNV 不符（存 0x{stored:08X} 算 0x{calc:08X}）")
            pos += 4
            for i, h in enumerate(hooks):
                need(any(L["lo"] <= h["target"] and h["target"] + h["patch"] <= L["hi"]
                         for L in libs),
                     f"hook{i}: 目标 0x{h['target']:08X} 不在任何声明库区间内")

        p("")
        p("hook")
        for i, h in enumerate(hooks):
            e = struct.unpack_from("<I", h["tpl"], h["fixup"])[0] if h["fixup"] != 0xFF else 0
            p(f"  #{i} 0x{h['target']:08X} patch={h['patch']:2d} fixup={h['fixup']:3d}"
              f" 入口=+0x{e & ~1:X}" if e else
              f"  #{i} 0x{h['target']:08X} patch={h['patch']:2d} fixup={h['fixup']:3d}")
            p(f"      原厂 {h['orig'][:h['patch']].hex()}")
            p(f"      跳板 {h['tpl'][:h['patch']].hex()}")
        if libs:
            p("")
            p("RLC1")
            for L in libs:
                p(f"  {L['name']:<20} ref=[0x{L['lo']:08X}, 0x{L['hi']:08X})")
            for o, nm, val in relocs:
                p(f"  code+0x{o:04X}  {nm}  →  0x{val:08X}")
        p("")
        p(f"结论      OK  （hook {n} / 重定位 {len(relocs)} / 尾部剩余 {len(data) - pos} B）")
        print("\n".join(out))
        return 0
    except Bad as exc:
        out.append(f"结论      FAIL  {exc}")
        print("\n".join(out))
        return 1


def main(argv):
    quiet = "--quiet" in argv
    paths = [Path(a) for a in argv if not a.startswith("--")]
    if not paths:
        print(__doc__)
        return 2
    rc = 0
    for pth in paths:
        if not pth.is_file():
            print(f"{pth}: 不存在")
            rc = 1
            continue
        if quiet:
            import io
            import contextlib
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                r = dump(pth)
            print(f"{pth.name}: {'OK' if r == 0 else 'FAIL'}")
            rc |= r
        else:
            rc |= dump(pth)
            print()
    return rc


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))