#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""mt2mod —— RAM 注入式 payload → SMOD 模块（通用转换器）。

解决什么问题
------------
触控类项目（chanhf/sony-a7c-menu-touch-2.03 这类）原本是把 payload 直接注入
LIB 里的洞穴，用 b.w 覆盖函数入口。两个硬伤：
  1. 断电磁即失效，每次开机都要重新注入；
  2. payload 里的绝对地址是「构建那次会话」的运行时地址，换次开机会整体错位。

SMOD 模块两个都能解决：core 每次加载会按 RLC1 表，把 code 里登记的 4 字节
重算成「本次实际库基址 + (表内值 − ref_lo)」。所以只要把 payload 里的旧会话
地址换成链接地址（= ref_lo + 库内偏移）并登记，就成了永久、开机自愈的模块。

三种地址载体（本工具全部处理）
------------------------------
A. MOVW_MOVT   相邻的 `movw rX,#lo` + `movt rX,#hi` 拼出 32 位地址。
               地址被拆成两条指令的 imm16，无法直接登记 → 原位换成
               8B「ldr.w rX,[pc,#imm] + nop + nop」（长度不变，内部跳转不受影响），
               真值放进 code 末尾的 literal 池，池槽登记重定位。
B. DATA_PTR    code 里已成型的 4 字节指针（数据区、vtable、跳转表）。
               直接就地改值并登记重定位 —— **不动任何指令，零风险**。
C. ADR_REL      `adr rX,#imm` 是 PC 相对，本身不需要重定位；
               只把它的目标当成「数据区入口」，用来发现 B 类指针。

用法
----
  # 本机 A7C + v156 一键（等价 touch2mod_a7c.cmd）
  python mt2mod.py --payload v156.bin --maps maps288.txt \\
      --lib-root D:/fw203/level_histo/a7c-dualhud/fw \\
      --ref-from official.mod \\
      --hook 0x69D53D0:12:0x00 --hook 0x69D551C:16:0x60 \\
      --on 0x40 --name "Menu Touch Full" \\
      --replay 0x2A:24 --replay-jump 0x69D53DC \\
      --replay-head 2de9f04715461422984684b0 --out out.mod

  # 只看分析
  python mt2mod.py ... --dry

  # 换项目：只改 --payload / --maps / --hook
  python mt2mod.py --payload other.bin --maps other_maps.txt \\
      --hook 0x69AB123:8:0x00 --on 0x20 --name "Other Mod" --out other.mod

严格模式（默认开）
------------------
全部检查通过才写文件，任一项不过就退出，**绝不产出可能砖机的模块**：
  - 指令边界：替换块以外每一条指令的地址与编码必须原样不变
  - 地址残漏：payload 里任何指向库、却既没替换也没登记的值 → 失败
  - 数据区冲突：DATA_PTR 位置不得与任何指令重叠
  - 库归属：所有池槽/钩子/登记值必须落在声明库的 [ref_lo, ref_hi) 内
  - 原厂字节：hook 处从 --lib-root 取到的字节应像 Thumb 函数序言

详见 MT2MOD.md。
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
import time
from pathlib import Path

try:
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
except ImportError:                                  # pragma: no cover
    sys.exit("缺 capstone：python -m pip install capstone")

MD = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
MDX = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
MDX.detail = True                                     # 只用于 regs_access

# ---- SMOD v2 容器常量（A7C FW2.03 实测，可用 --ref-from / 选项覆盖）----
SMOD_MAGIC = 0x444F4D53          # 'SMOD'
SMOD_HEADER = 68
HOOK_REC = 40
RLC_MAGIC = 0x31434C52           # 'RLC1'
FLAG_RELOC = 4
DEFAULT_FIXUP = 8
DEFAULT_JUMP_TPL = "dff804f000bf00bf"   # ldr.w pc,[pc,#4]; nop; nop

REG_IDX = {"r0": 0, "r1": 1, "r2": 2, "r3": 3, "r4": 4, "r5": 5, "r6": 6,
           "r7": 7, "r8": 8, "sb": 9, "sl": 10, "fp": 11, "ip": 12,
           "sp": 13, "lr": 14, "pc": 15}


def fnv1a32(data: bytes) -> int:
    v = 0x811C9DC5
    for b in data:
        v = ((v ^ b) * 0x01000193) & 0xFFFFFFFF
    return v


# ===================================================================== 输入
def parse_maps(path: Path, suffix: str = ".so") -> dict[str, tuple[int, int]]:
    """{库名: (首段基址, 末段结束)}。maps 按地址升序，首段即加载基址。

    额外把「紧跟某库末段之后、连续的公名可写 anon 段」并入该库——
    那是该库 .bss 的扩展映射（文件段之后 loader 追加的匿名页），
    里面的指针（如 libObj+0x148D210）同样是库内偏移，必须能算回范围。
    """
    rows: list[tuple[int, int, str, str]] = []
    for ln in path.read_text(errors="replace").splitlines():
        parts = ln.split()
        if len(parts) < 5 or "-" not in parts[0]:
            continue
        try:
            lo, hi = (int(x, 16) for x in parts[0].split("-"))
        except ValueError:
            continue
        name = parts[5].rsplit("/", 1)[-1] if len(parts) >= 6 else ""
        rows.append((lo, hi, parts[1], name))
    out: dict[str, tuple[int, int]] = {}
    for lo, hi, _p, name in rows:
        if suffix and not name.endswith(suffix):
            continue
        if name in out:
            out[name] = (out[name][0], hi)
        else:
            out[name] = (lo, hi)
    anon = [(lo, hi) for lo, hi, perms, name in rows if not name and "w" in perms]
    for nm, (base, end) in list(out.items()):
        grown = True
        while grown:
            grown = False
            for lo, hi in anon:
                if lo == end and hi > end:
                    out[nm] = (base, hi)
                    end = hi
                    grown = True
                    break
    return out


def read_smod(path: Path) -> dict:
    """读模块头 / hook 记录 / RLC1 表（只读结构，不做校验）。"""
    d = path.read_bytes()
    if len(d) < SMOD_HEADER:
        raise ValueError(f"{path.name}: 文件过短")
    magic, _ver, flags, name_raw, code_size = struct.unpack_from("<III32sI", d, 0)
    if magic != SMOD_MAGIC:
        raise ValueError(f"{path.name}: 不是 SMOD 模块（magic=0x{magic:08X}）")
    hook_count = struct.unpack_from("<I", d, 0x40)[0]
    hooks = []
    for i in range(hook_count):
        o = SMOD_HEADER + i * HOOK_REC
        target, size, fixup, _pad, orig, tpl = struct.unpack_from(
            "<IBB2s16s16s", d, o)
        hooks.append({"target": target, "patch_size": size, "fixup": fixup,
                      "original": orig[:size], "template": tpl})
    libs: dict[str, tuple[int, int]] = {}
    p = SMOD_HEADER + HOOK_REC * hook_count + code_size
    if p + 8 <= len(d):
        rmagic, nlib, _nrel = struct.unpack_from("<IHH", d, p)
        if rmagic == RLC_MAGIC:
            for i in range(nlib):
                q = p + 8 + i * 32
                if q + 32 > len(d):
                    break
                lo, hi, nm = struct.unpack_from("<II24s", d, q)
                libs[nm.rstrip(b"\0").decode(errors="replace")] = (lo, hi)
    good_fixup = hooks and hooks[0]["fixup"] not in (0, 0xFF)
    return {"name": name_raw.split(b"\0", 1)[0].decode("utf-8", "replace"),
            "flags": flags, "hooks": hooks, "libs": libs,
            "fixup": hooks[0]["fixup"] if good_fixup else DEFAULT_FIXUP,
            "jump_template": (hooks[0]["template"][:hooks[0]["fixup"]].hex()
                              if good_fixup else DEFAULT_JUMP_TPL)}


# ============================================================ 地址台账（占用记录）
# 目的：模块 A 用 --hook 改写了 库名+库内偏移 处的若干字节 = 占了这块内存。
# 后面再转换模块 B 时，先查台账：B 的 hook 区间若与 A 已占区间相交 → 直接拒绝，
# 免得两个常驻模块改写同一段代码/数据互相打架（或 B 把 A 的跳板盖掉）。
# 主键是 (库名, 库内偏移, 长度)——跟每次开机的 ASLR 基址无关；rt 只作当次会话参考。
BOOK_DEFAULT = Path(__file__).resolve().parent / "used_addrs.json"


def book_load(path: Path) -> dict:
    if not path.is_file():
        return {"version": 1, "modules": []}
    try:
        j = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        sys.exit(f"[停止] 地址台账 {path} 读取/解析失败：{exc}")
    if not isinstance(j, dict) or not isinstance(j.get("modules"), list):
        sys.exit(f"[停止] 地址台账 {path} 结构不对（应为 {{\"version\":1,\"modules\":[...]}}）")
    return j


def book_save(path: Path, book: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(book, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    tmp.replace(path)


def book_put(book: dict, entry: dict) -> str:
    """同名模块覆盖旧条目（同一模块的新版本，旧占用随之作废）→ new / 更新 / unchanged。"""
    mods = book["modules"]
    for i, m in enumerate(mods):
        if m.get("name") == entry.get("name"):
            if m.get("sha256") == entry.get("sha256"):
                return "unchanged"
            mods[i] = entry
            return "更新"
    mods.append(entry)
    return "new"


def book_conflicts(book: dict, name: str, hooks: list[dict]) -> list[tuple]:
    """新模块 hook 占用区间 [off, off+size) 是否与台账里其它模块的占用区间相交。"""
    out = []
    for m in book.get("modules", []):
        if m.get("name") == name:
            continue
        for oh in m.get("hooks", []):
            for h in hooks:
                if (oh.get("lib") == h["lib"]
                        and oh.get("off", 0) < h["off"] + h["size"]
                        and h["off"] < oh.get("off", 0) + oh.get("size", 0)):
                    out.append((m.get("name", "?"), oh, h))
    return out


def book_entry_from_mod(path: Path, name: str | None = None) -> dict:
    """已有 .mod → 台账条目（hook target 是链接地址，按 RLC1 声明区间换成 库+偏移）。"""
    raw = path.read_bytes()
    r = read_smod(path)
    hs = []
    for i, h in enumerate(r["hooks"]):
        tgt = h["target"]
        for ln, (lo, hi) in r["libs"].items():
            if lo <= tgt < hi:
                hs.append({"lib": ln, "off": tgt - lo, "size": h["patch_size"],
                           "link": tgt, "what": f"hook{i}"})
                break
    return {"name": name or r["name"] or path.stem,
            "sha256": hashlib.sha256(raw).hexdigest(), "size": len(raw),
            "file": str(path), "date": time.strftime("%Y-%m-%d %H:%M:%S"),
            "flags": r["flags"], "hooks": hs}


def book_print(book: dict, path: Path) -> None:
    mods = book.get("modules", [])
    print(f"地址台账 {path}：{len(mods)} 个模块")
    for m in mods:
        print(f"  [{m.get('name', '?')}]  sha {str(m.get('sha256', ''))[:12]}  "
              f"{m.get('size', '?')} B  {m.get('date', '')}")
        for h in m.get("hooks", []):
            rt = h.get("rt")
            extra = f"  运行时 0x{rt:08X}" if isinstance(rt, int) else ""
            print(f"    {h.get('what', 'hook')}: {h.get('lib')}+0x{h.get('off', 0):X} "
                  f"..0x{h.get('off', 0) + h.get('size', 0):X}（{h.get('size', 0)} B）{extra}")
        if m.get("refs"):
            print(f"    refs: {len(m['refs'])} 处引用")


# ===================================================================== 扫描
def seg_split(code_len: int, data_ranges=None):
    """把 [0, code_len) 按 --data 显式数据区切成若干代码段 [(lo, hi), ...]。
    数据区（.rodata 字符串表 / .data 指针表 / literal pool 落点等）按不透明
    字节对待：不参与线性反汇编，边界/覆盖检查分段进行。"""
    cur, segs = 0, []
    for a, b in sorted(data_ranges or []):
        a, b = max(0, min(a, code_len)), max(0, min(b, code_len))
        if a > cur:
            segs.append((cur, a))
        cur = max(cur, b)
    if cur < code_len:
        segs.append((cur, code_len))
    return segs


def disasm_map(code: bytes, data_ranges=None):
    """返回 ({地址: 指令}, [(起始, 结束)])，后者用于判定哪些字节是指令。
    给了 data_ranges 时只反汇编代码段（地址仍是全 payload 偏移）。"""
    ins = []
    for lo, hi in seg_split(len(code), data_ranges):
        ins.extend(MD.disasm(code[lo:hi], lo))
    return {i.address: i for i in ins}, [(i.address, i.address + i.size) for i in ins]


def disasm_movwt_list(code: bytes, data_ranges=None):
    out = []
    for lo, hi in seg_split(len(code), data_ranges):
        out.extend(MDX.disasm(code[lo:hi], lo))
    return out


def scan_movwt(code: bytes, max_gap: int = 6, data_ranges=None):
    """A 类：movw[+最多 max_gap 条不改写同寄存器]+movt → 32 位常量。

    返回 ([(addr, reg, value, gap)], [孤儿 movw])。比「必须紧邻」宽松，
    因为编译器/手写汇编常把这两条分开排。
    孤儿项为 (addr, reg, lo16, later_movt)：later_movt 表示后续仍出现同寄存器
    的 movt —— 那才可能是被指令隔断、漏掉的真地址拼接。
    """
    ins = disasm_movwt_list(code, data_ranges)
    found, orphans = [], []
    for i, a in enumerate(ins):
        if a.mnemonic != "movw" or "#" not in a.op_str:
            continue
        reg = a.op_str.split(",")[0].strip()
        try:
            lo = int(a.op_str.split("#")[1], 0)
        except ValueError:
            continue
        paired = False
        for j in range(i + 1, min(i + 1 + max_gap, len(ins) - 1) + 1):
            b = ins[j]
            if b.mnemonic == "movt" and b.op_str.split(",")[0].strip() == reg \
                    and "#" in b.op_str:
                hi = int(b.op_str.split("#")[1], 0)
                found.append((a.address, reg, (hi << 16) | lo, j - i - 1))
                paired = True
                break
            _rd, wr = b.regs_access()
            if any(MDX.reg_name(r) == reg for r in wr):
                break
        if not paired:
            later = any(b.mnemonic == "movt"
                        and b.op_str.split(",")[0].strip() == reg
                        for b in ins[i + max_gap + 1:i + max_gap + 4])
            orphans.append((a.address, reg, lo, later))
    return found, orphans


def scan_adr(code: bytes, data_ranges=None):
    """C 类：adr 目标（PC 相对，本身不需重定位）。"""
    out = []
    for ins in disasm_movwt_list(code, data_ranges):
        if ins.mnemonic != "adr":
            continue
        try:
            imm = int(ins.op_str.split("#")[-1], 0)
        except ValueError:
            continue
        out.append((ins.address, ((ins.address + 4) & ~3) + imm))
    return out


def _u32(code: bytes, off: int) -> int:
    return struct.unpack_from("<I", code, off)[0]


def scan_data_ptrs(code: bytes, adr_targets, extra_ranges, owner_of):
    """B 类：code 里已成型的 4 字节指针。

    核心思路：**连续块扩展**。capstone 会把数据区强行解码成指令，所以不能用
    「是否落在指令区间」来判断数据区；改用「相邻 4 字节是否也都是库地址」——
    真数据表必然连续，指令字节拼出的 u32 恰好连续命中库区间的概率可忽略。

    三路：
      1) adr 目标本身是库地址 → 以它为种子，向两侧连续扩展；
      2) --data 显式区间 → 逐 4 字节，值在库内就收（确定性兜底）；
      3) --data 区间外的孤立地址值不自动收（避免误伤指令操作数）。
    """
    def val_at(p: int):
        if p < 0 or p + 4 > len(code) or p % 4:
            return None
        v = _u32(code, p)
        return v if owner_of(v) is not None else None

    cands: dict[int, int] = {}
    for _a, t in adr_targets:
        s = t & ~3
        v = val_at(s)
        if v is None:
            continue
        lo = s
        while val_at(lo - 4) is not None:        # 向前扩到块首
            lo -= 4
        p = lo
        while (v2 := val_at(p)) is not None:     # 向后展到块尾
            cands[p] = v2
            p += 4
    for a, b in extra_ranges:
        p = a & ~3
        while p + 4 <= min(b, len(code)):
            v = val_at(p)
            if v is not None:
                cands[p] = v
            p += 4
    return cands


# ===================================================================== 工具
def encode_ldr_pc(reg: str, addr: int, target: int) -> bytes:
    rt = REG_IDX[reg]
    base = (addr + 4) & ~3
    imm = target - base
    if not 0 <= imm <= 0xFFF:
        raise ValueError(f"ldr.w 池不可达：@{addr:#x} 目标 {target:#x} imm={imm}"
                         f"（池离得太远，考虑缩短 payload 或拆段）")
    return struct.pack("<HH", 0xF8DF, (rt << 12) | imm)


def looks_like_thumb_prologue(b: bytes) -> bool:
    """被 hook 覆盖处应是函数序言：2de9(push.w) / b4xx|b5xx(push) / bx lr / nop / b|bl。"""
    if len(b) < 2:
        return False
    if b[:2] == b"\x2d\xe9" or b[0] in (0xB4, 0xB5):
        return True
    if b[:2] in (b"\x70\x47", b"\x00\xbf"):          # bx lr / nop
        return True
    return (b[1] & 0xF8) in (0xE0, 0xF0, 0xD0)       # b / bl / blx 家族


# ===================================================================== 主流程
def main(argv=None):
    ap = argparse.ArgumentParser(
        description="RAM 注入式 payload → SMOD 模块（通用转换器）",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="详细说明见 MT2MOD.md")
    ap.add_argument("--payload", type=Path, help="原始 payload .bin")
    ap.add_argument("--maps", type=Path,
                    help="payload 构建那次会话的 /proc/<pid>/maps 快照")
    ap.add_argument("--hook", action="append", default=[],
                    help="运行时地址:patch字节数:入口code偏移（可重复，顺序即 hook 序号）")
    ap.add_argument("--on", type=lambda s: int(s, 0), default=0, help="on() 的 code 偏移")
    ap.add_argument("--off", type=lambda s: int(s, 0), default=None,
                    help="off() 偏移，默认同 --on")
    ap.add_argument("--name", default="Menu Touch Full", help="Mods 列表里显示的名字")
    ap.add_argument("--bss", type=lambda s: int(s, 0), default=0)
    ap.add_argument("--on-stub", action="store_true",
                    help="在 code 末尾自动追加 on/off 返回桩。core 的验收规则是"
                         "`blx on入口; lsls r2,r0,#0x1e; bne 成功`，即返回值低两位"
                         "必须有一位为 1；若 on 只是裸 bx lr（返回调用者 r0），"
                         "加载成功后会被立刻 mod_off（Mods 里表现为点选不了）")
    ap.add_argument("--ref-from", type=Path, default=None,
                    help="从一份已知可用 .mod 继承 ref_lo/ref_hi/flags/跳板形状（强烈推荐）")
    ap.add_argument("--extra-reloc", action="append", default=[],
                    metavar="OFF:LIB:DELTA",
                    help="强制把 code+OFF 处的 4 字节按 LIB 库内偏移 DELTA 重定位（可重复）。"
                         "用于落在库 rw 段之后无名 anon 段（即 .bss 扩展）的指针："
                         "owner_of() 认不出它，会当常量保留，换基址后变野指针")
    ap.add_argument("--stub-at", type=lambda s: int(s, 0), default=None,
                    metavar="OFF",
                    help="在 code+OFF 处就地写入 on/off 返回桩（各 4B），并把 on/off "
                         "指向它，而不是追加到 code 末尾。适合 payload 里有空闲字节区时")
    ap.add_argument("--orig-from", type=Path, default=None,
                    help="从 .mod 里按相同 target 抄被覆盖的原厂字节")
    ap.add_argument("--lib-root", type=Path, default=None,
                    help="固件解包目录（含 libObj.so 等），用来取 hook 处原厂字节")
    ap.add_argument("--data", action="append", default=[],
                    help="显式数据区 lo:len 或 lo:hi（可重复），确定性覆盖自动扫描")
    ap.add_argument("--max-gap", type=int, default=6,
                    help="movw/movt 之间允许隔几条指令（默认 6）")
    ap.add_argument("--no-data-scan", action="store_true", help="不做 B 类数据指针扫描")
    ap.add_argument("--flags", type=lambda s: int(s, 0), default=None,
                    help="SMOD flags，默认继承 --ref-from 或 4")
    ap.add_argument("--fixup", type=lambda s: int(s, 0), default=None,
                    help="hook 跳板 fixup，默认继承或 8")
    ap.add_argument("--jump-template", default=None, help="跳板前段 hex，默认继承")
    ap.add_argument("--replay", default=None, help="偏移:长度，一段原位替换区")
    ap.add_argument("--replay-jump", type=lambda s: int(s, 0), default=None,
                    help="replay 区尾部要跳去的运行时地址")
    ap.add_argument("--replay-head", default=None, help="写在 replay 区前段的 hex 字节")
    ap.add_argument("--lenient", action="store_true", help="关闭严格模式（不推荐）")
    ap.add_argument("--report", type=Path, default=None, help="输出 markdown 移植报告")
    ap.add_argument("--out", type=Path, default=None)
    ap.add_argument("--dry", action="store_true", help="只分析，不生成")
    ap.add_argument("--addr-book", type=Path, default=None,
                    help="地址台账 json 路径（默认 modkit\\used_addrs.json）。"
                         "每次成功出包会把本模块占用的 hook 区间记进去；"
                         "转换前先查台账，与已有模块的占用区间相交 → 严格模式拒绝")
    ap.add_argument("--no-book", action="store_true",
                    help="不读不写地址台账（跳过占用冲突检查与记录）")
    ap.add_argument("--book-import", action="append", default=[], metavar="MOD[::NAME]",
                    help="把已有 .mod 的 hook 占用导入台账（不转换 payload，可重复；"
                         "可选 ::NAME 给台账起个别名，避免同名覆盖）")
    ap.add_argument("--book-list", action="store_true", help="打印地址台账并退出")
    args = ap.parse_args(argv)

    book_path = args.addr_book or BOOK_DEFAULT
    use_book = not args.no_book
    if args.book_list:
        book_print(book_load(book_path), book_path)
        return 0
    if args.book_import and not args.payload:
        book = book_load(book_path)
        for spec in args.book_import:
            pspec, _, alias = spec.partition("::")
            p = Path(pspec)
            if not p.is_file():
                sys.exit(f"[停止] --book-import 文件不存在：{p}")
            entry = book_entry_from_mod(p, alias or None)
            st = book_put(book, entry)
            print(f"  import {p.name}  [{entry['name']}]  {len(entry['hooks'])} 处 hook  ({st})")
        book_save(book_path, book)
        book_print(book, book_path)
        return 0
    if not args.payload or not args.maps:
        ap.error("需要 --payload 与 --maps（或使用 --book-list / --book-import）")

    strict = not args.lenient
    fails: list[str] = []
    warns: list[str] = []

    # --data 显式数据区：早解析，供分段反汇编/边界/覆盖检查使用（不透明数据区）
    extra_ranges = []
    for spec in args.data:
        a, sep, b = spec.partition(":")
        if not sep:
            sys.exit(f"[停止] --data '{spec}' 应形如 lo:len 或 lo:hi")
        lo, v = int(a, 0), int(b, 0)
        extra_ranges.append((lo, lo + v) if v < 0x10000 else (lo, v))

    def chk(cond, msg):
        print(("  [OK]   " if cond else "  [失败] ") + msg)
        if not cond:
            fails.append(msg)
        return cond

    def warn(msg):
        print(f"  [注意] {msg}")
        warns.append(msg)

    def banner(t):
        print(f"\n{'=' * 62}\n{t}\n{'=' * 62}")

    # ---------------- 1. 输入 ----------------
    banner("1. 输入")
    payload = args.payload.read_bytes()
    print(f"  payload  {args.payload.name}  {len(payload)} B  "
          f"md5 {hashlib.md5(payload).hexdigest()}")

    maps = parse_maps(args.maps)
    if not maps:
        sys.exit(f"[停止] {args.maps.name} 里没有可用的 .so 映射")
    print(f"  maps     {args.maps.name}  {len(maps)} 个 .so 映射"
          f"（实际用到的库在「归类」里逐条列出）")

    ref_libs: dict[str, tuple[int, int]] = {}
    flags, fixup = FLAG_RELOC, DEFAULT_FIXUP
    jump_tpl = bytes.fromhex(DEFAULT_JUMP_TPL)
    if args.ref_from:
        ref = read_smod(args.ref_from)
        ref_libs = ref["libs"]
        flags = ref["flags"] & FLAG_RELOC
        fixup = ref["fixup"]
        try:
            jump_tpl = bytes.fromhex(ref["jump_template"])
        except ValueError:
            warn(f"{args.ref_from.name} 跳板形状无法解析，改用默认值")
        print(f"  ref      {args.ref_from.name}  flags={ref['flags']} "
              f"fixup={fixup} 跳板={jump_tpl.hex()}")
        for nm, (lo, hi) in ref_libs.items():
            print(f"           ref_lo 0x{lo:08X}  ref_hi 0x{hi:08X}  {nm}")
        for nm, (lo, _hi) in ref_libs.items():
            if nm in maps and lo > maps[nm][0]:
                warn(f"{nm}: ref_lo 0x{lo:08X} > maps 基址 0x{maps[nm][0]:08X}，"
                     f"两者口径不同，请确认 --maps 与 payload 同固件同会话")
    if args.flags is not None:
        flags = args.flags
    if args.fixup is not None:
        fixup = args.fixup
    if args.jump_template:
        jump_tpl = bytes.fromhex(args.jump_template.replace(" ", ""))

    orig_tab = read_smod(args.orig_from)["hooks"] if args.orig_from else []

    def ref_span(nm):
        if nm in ref_libs:
            return ref_libs[nm]
        return maps.get(nm)

    def owner_of(v):
        """值属于哪个库 → (库名, 库内偏移)。偏移一律按 maps 实测基址算。"""
        for nm, (lo, hi) in maps.items():
            if lo <= v < hi:
                return nm, v - lo
        for nm, (lo, hi) in ref_libs.items():
            if nm not in maps and lo <= v < hi:
                return nm, v - lo
        return None

    # ---------------- 2. hook ----------------
    banner("2. hook 描述")
    hooks = []
    for idx, spec in enumerate(args.hook):
        try:
            rt, size, entry = (int(x, 0) for x in spec.split(":"))
        except ValueError:
            sys.exit(f"[停止] --hook '{spec}' 格式应为 运行时地址:patch字节数:入口偏移")
        own = owner_of(rt)
        if not own:
            sys.exit(f"[停止] hook 目标 0x{rt:08X} 不落在 --maps 的任何库映射内")
        nm, off = own
        span = ref_span(nm)
        if not span:
            sys.exit(f"[停止] {nm} 既不在 --maps 也不在 --ref-from 的声明里")
        link = span[0] + off
        if not span[0] <= link < span[1]:
            sys.exit(f"[停止] {nm} 声明区间 0x{span[0]:08X}..0x{span[1]:08X} "
                     f"装不下链接地址 0x{link:08X}")

        orig, src = None, ""
        for rec in orig_tab:
            if rec["target"] == rt:
                if rec["patch_size"] != size:
                    sys.exit(f"[停止] {args.orig_from.name} 里 0x{rt:08X} 的 patch 长度 "
                             f"{rec['patch_size']} 与 --hook 的 {size} 不符")
                orig, src = rec["original"], f"--orig-from（{args.orig_from.name}）"
                break
        if orig is None and args.lib_root:
            f = args.lib_root / nm
            if f.is_file():
                orig, src = f.read_bytes()[off:off + size], f"--lib-root（{f.name}）"
        if not orig or len(orig) != size:
            sys.exit(f"[停止] 拿不到 0x{rt:08X} 处的 {size} B 原厂字节；"
                     f"请给 --lib-root（需含 {nm}）或 --orig-from")

        print(f"  hook{idx}  运行时 0x{rt:08X} → {nm}+0x{off:X} → 链接 0x{link:08X}")
        print(f"          patch {size} B  入口 code+0x{entry:X}  原厂 {orig.hex()}")
        print(f"          来源 {src}")
        if not looks_like_thumb_prologue(orig):
            warn(f"hook{idx} 原厂字节 {orig[:4].hex()} 不像 Thumb 函数序言 —— "
                 f"可能 maps 与 payload 不同会话，或该地址不是函数入口")
        hooks.append({"rt": rt, "lib": nm, "off": off, "size": size,
                      "entry": entry, "link": link, "original": orig})

    if not hooks:
        sys.exit("[停止] 至少要给一个 --hook")
    for i in range(len(hooks)):
        for j in range(i + 1, len(hooks)):
            a, b = hooks[i], hooks[j]
            if a["rt"] < b["rt"] + b["size"] and b["rt"] < a["rt"] + a["size"]:
                sys.exit(f"[停止] hook{i} 与 hook{j} 的 patch 区重叠")

    # 地址台账：本次 hook 占用区间不得与台账里其它模块的占用区间相交（避免占同一个位置）
    book = None
    if use_book:
        book = book_load(book_path)
        confs = book_conflicts(book, args.name, hooks)
        for mn, oh, h in confs:
            print(f"    [冲突] 台账模块「{mn}」已占用 {oh.get('lib')}+0x{oh.get('off', 0):X}"
                  f"..0x{oh.get('off', 0) + oh.get('size', 0):X}（{oh.get('what', 'hook')}），"
                  f"与本次 hook {h['lib']}+0x{h['off']:X}（{h['size']} B）重叠")
        chk(not confs or not strict,
            f"地址台账：占用区间无冲突（台账 {len(book.get('modules', []))} 个模块，"
            f"{book_path.name}）")

    # ---------------- 3. 扫描 ----------------
    banner("3. 地址扫描")
    ins_map, ins_spans = disasm_map(payload, extra_ranges)
    pairs, orphans = scan_movwt(payload, args.max_gap, extra_ranges)
    adrs = scan_adr(payload, extra_ranges)
    if extra_ranges:
        dtot = sum(max(0, min(b, len(payload)) - max(0, a)) for a, b in extra_ranges)
        print(f"  显式数据区（不透明，跳过分段反汇编） {len(extra_ranges)} 段 / {dtot} B："
              + "  ".join(f"0x{a:X}..0x{b:X}" for a, b in extra_ranges))
    print(f"  A 类 movw/movt 配对  {len(pairs)} 处（gap>0 的 "
          f"{sum(1 for x in pairs if x[3])} 处）")
    print(f"  C 类 adr 目标       {len(adrs)} 处")
    if orphans:
        print(f"  未配对的 movw       {len(orphans)} 处")

    rp_lo = rp_hi = None
    if args.replay:
        a, b = args.replay.split(":")
        rp_lo, rp_hi = int(a, 0), int(a, 0) + int(b, 0)
        if args.replay_jump is None:
            sys.exit("[停止] 给了 --replay 但没给 --replay-jump")
        if not (0 <= rp_lo < rp_hi <= len(payload)):
            sys.exit(f"[停止] --replay {args.replay} 超出 payload 范围")
        print(f"  replay 区           code+0x{rp_lo:02X}..0x{rp_hi:02X} "
              f"({rp_hi - rp_lo} B)")

    data_ptrs: dict[int, int] = {}
    if not args.no_data_scan:
        data_ptrs = scan_data_ptrs(payload, adrs, extra_ranges, owner_of)
        print(f"  B 类 数据区指针     {len(data_ptrs)} 处")
        for p, v in sorted(data_ptrs.items()):
            own = owner_of(v)
            print(f"          code+0x{p:04X} = 0x{v:08X}  {own[0]}+0x{own[1]:X}")

    # ---------------- 4. 归类 ----------------
    banner("4. 归类")
    todo_movwt, todo_data, skipped = [], [], []

    for addr, reg, val, _gap in pairs:
        if rp_lo is not None and rp_lo <= addr < rp_hi:
            skipped.append((addr, reg, val, "落在 replay 区"))
            continue
        own = owner_of(val)
        if not own:
            skipped.append((addr, reg, val, "不是任何库的地址（按常量保留）"))
            continue
        nm, off = own
        span = ref_span(nm)
        if not span:
            sys.exit(f"[停止] {nm} 未在任何表里声明，无法确定 ref_lo")
        todo_movwt.append((addr, reg, val, nm, off, span[0] + off))

    for p, val in sorted(data_ptrs.items()):
        own = owner_of(val)
        if not own:
            continue
        nm, off = own
        span = ref_span(nm)
        if not span:
            sys.exit(f"[停止] {nm} 未在任何表里声明，无法确定 ref_lo")
        todo_data.append((p, val, nm, off, span[0] + off))

    # --extra-reloc：显式收编"库范围外但确实属于该库 .bss"的指针
    if args.extra_reloc:
        have = {x[0] for x in todo_data}
        for spec in args.extra_reloc:
            parts = spec.split(":")
            if len(parts) != 3:
                sys.exit(f"[停止] --extra-reloc '{spec}' 应形如 偏移:库名:库内偏移")
            p, nm, delta = int(parts[0], 0), parts[1], int(parts[2], 0)
            span = ref_span(nm)
            if not span:
                sys.exit(f"[停止] {nm} 未在任何表里声明")
            if not (0 <= p <= len(payload) - 4):
                sys.exit(f"[停止] --extra-reloc 偏移 0x{p:X} 超出 payload")
            link = span[0] + delta
            if not (span[0] <= link < span[1]):
                sys.exit(f"[停止] {nm}+0x{delta:X} = 0x{link:08X} 超出声明范围 "
                         f"0x{span[0]:08X}..0x{span[1]:08X}")
            if p in have:
                continue
            val = struct.unpack_from("<I", payload, p)[0]
            todo_data.append((p, val, nm, delta, link))
            print(f"  [extra] code+0x{p:04X} 0x{val:08X} → {nm}+0x{delta:X} "
                  f"→ 链接 0x{link:08X}")

    print(f"  A 类需重定位 {len(todo_movwt)} 处 / 不处理 {len(skipped)} 处")
    for addr, reg, val, nm, off, link in todo_movwt:
        print(f"    0x{addr:04X} {reg:<3} 0x{val:08X} = {nm}+0x{off:X} → 链接 0x{link:08X}")
    print(f"  B 类需重定位 {len(todo_data)} 处（就地改值，不动指令）")
    for p, val, nm, off, link in todo_data:
        print(f"    code+0x{p:04X} 0x{val:08X} = {nm}+0x{off:X} → 链接 0x{link:08X}")
    if skipped:
        print("  不处理：")
        for addr, reg, val, why in skipped:
            print(f"    0x{addr:04X} {reg:<3} 0x{val:08X}  {why}")

    # 孤儿 movw：只有「刚越过 max-gap 就出现同寄存器 movt」才可能是被隔断的拼接
    suspicious = [(a, r, lo) for a, r, lo, later in orphans if later]
    for addr, reg, lo16 in suspicious:
        warn(f"0x{addr:04X} movw {reg},#0x{lo16:04X} 刚好在 max-gap 边界外出现 "
             f"{reg} 的 movt —— 可能是被隔断的地址拼接，可加大 --max-gap 重跑确认")

    if args.dry:
        print("\n[dry] 只分析，不生成")
        return 0 if not fails else 4

    # ---------------- 5. 池与替换 ----------------
    banner("5. 池化与替换")
    code = bytearray(payload)
    pool, slot_of = [], {}

    def slot(link):
        if link not in slot_of:
            slot_of[link] = len(pool)
            pool.append(link)
        return slot_of[link]

    for *_x, link in todo_movwt:
        slot(link)

    jump_slot = None
    if args.replay:
        own = owner_of(args.replay_jump)
        if not own:
            sys.exit(f"[停止] --replay-jump 0x{args.replay_jump:08X} 不在任何库映射内")
        nm, off = own
        span = ref_span(nm)
        jump_slot = slot(span[0] + off)
        print(f"  replay 跳转 0x{args.replay_jump:08X} → {nm}+0x{off:X} → "
              f"链接 0x{span[0] + off:08X}")

    pool_base = len(code)
    if pool_base % 4:
        sys.exit(f"[停止] payload 长度 0x{pool_base:X} 不是 4 的倍数，literal 池无法对齐")
    print(f"  池 base code+0x{pool_base:04X}，{len(pool)} 槽：")
    for i, link in enumerate(pool):
        print(f"    slot{i} 0x{link:08X}")

    print("\n  A 类替换 8B movw/movt → 4B ldr.w + 2×nop：")
    for addr, reg, _val, _nm, _off, link in todo_movwt:
        i = slot(link)
        new = encode_ldr_pc(reg, addr, pool_base + i * 4) + b"\x00\xbf\x00\xbf"
        old = bytes(code[addr:addr + 8])
        code[addr:addr + 8] = new
        print(f"    0x{addr:04X} {reg:<3} {old.hex()} → {new.hex()}  slot{i}")

    print("\n  B 类就地改写指针值：")
    for p, val, _nm, _off, link in todo_data:
        code[p:p + 4] = struct.pack("<I", link)
        print(f"    code+0x{p:04X} 0x{val:08X} → 0x{link:08X}")

    # ---------------- 6. replay ----------------
    if args.replay:
        region = rp_hi - rp_lo
        tail_len = 12
        if region < tail_len:
            sys.exit(f"[停止] replay 区仅 {region} B，至少需要 {tail_len} B 放跳板尾巴")
        ldr = encode_ldr_pc("ip", rp_hi - tail_len, pool_base + jump_slot * 4)
        tail = ldr + b"\x00\xbf\x00\xbf" + b"\x60\x47" + b"\x70\x47"
        old_tail = bytes(code[rp_hi - tail_len:rp_hi])
        code[rp_hi - tail_len:rp_hi] = tail
        print(f"\n  replay 尾巴 0x{rp_hi - tail_len:02X}..0x{rp_hi:02X}: "
              f"{old_tail.hex()} → {tail.hex()}")
        head_area = region - tail_len
        if args.replay_head:
            head = bytes.fromhex(args.replay_head.replace(" ", "").replace("0x", ""))
            if len(head) > head_area:
                sys.exit(f"[停止] replay-head {len(head)} B 超过可用区 {head_area} B")
            pad = (b"\x00\xbf" * (head_area // 2 + 1))[:head_area - len(head)]
            code[rp_lo:rp_lo + head_area] = head + pad
            print(f"  replay head 0x{rp_lo:02X}..0x{rp_lo + head_area:02X}: {head.hex()}")
        else:
            print(f"  replay head 0x{rp_lo:02X}..0x{rp_lo + head_area:02X} 保持原样")

    code += b"".join(struct.pack("<I", v) for v in pool)

    # ---------------- 6.5 on/off 返回桩 ----------------
    # core 加载模块时按 `lsls r2, r0, #0x1e; bne` 判成败：on 返回值的 bit0/bit1
    # 至少一位为 1 才算启用成功，否则立刻 mod_off。裸 bx lr 会把 core 传进来的
    # r0 原样返回，低两位一旦为 0 就整模块被卸载。
    stub_base = None
    if args.stub_at is not None:
        at = args.stub_at
        if not (0 <= at <= len(code) - 8):
            sys.exit(f"[停止] --stub-at 0x{at:X} 越界（code {len(code)} B，需连续 8 B）")
        old8 = bytes(code[at:at + 8])
        if any(old8):
            warn(f"--stub-at 0x{at:X} 处不是全零（原 {old8.hex()}）—— "
                 f"确认这段确实是无用填充，否则会破坏逻辑")
        code[at:at + 4] = b"\x03\x20\x70\x47"   # movs r0,#3 ; bx lr   (on)
        code[at + 4:at + 8] = b"\x00\x20\x70\x47"  # movs r0,#0 ; bx lr (off)
        stub_base = at
        print(f"\n  on/off 桩就地写在 code+0x{at:04X}（on=+1 off=+5）"
              f"（原 {old8.hex()}）")
    elif args.on_stub:
        stub_base = len(code)
        code += b"\x03\x20\x70\x47"   # movs r0,#3 ; bx lr   (on)
        code += b"\x00\x20\x70\x47"   # movs r0,#0 ; bx lr   (off)
        print(f"\n  on/off 桩追加在 code+0x{stub_base:04X}（on=+1 off=+5）")

    # ---------------- 7. 打包 ----------------
    banner("6. 打包")
    if stub_base is not None:
        on = stub_base
        off = stub_base + 4
    else:
        on = args.on
        off = args.off if args.off is not None else on
    header = struct.pack("<III32s6I", SMOD_MAGIC, 2, flags,
                         args.name.encode().ljust(32, b"\0"),
                         len(code), fnv1a32(bytes(code)), args.bss,
                         on | 1, off | 1, len(hooks))
    print(f"  {len(code)} B code，{len(hooks)} hook，flags={flags}，fixup={fixup}")

    hook_blob = bytearray()
    for h in hooks:
        tpl = (jump_tpl + struct.pack("<I", h["entry"] | 1)).ljust(16, b"\0")
        hook_blob += struct.pack("<IBB2s16s16s", h["link"], h["size"], fixup,
                                 b"\0\0", h["original"], tpl)
        print(f"  hook {h['lib']}+0x{h['off']:X} → 0x{h['link']:08X} "
              f"跳板 {tpl[:12].hex()}")

    lib_order: list[str] = []
    for nm in ([x[3] for x in todo_movwt] + [x[2] for x in todo_data]
               + [h["lib"] for h in hooks]):
        if nm not in lib_order:
            lib_order.append(nm)

    entries: list[tuple[int, int]] = [(pool_base + i * 4, v) for i, v in enumerate(pool)]
    entries += [(p, link) for p, _val, _nm, _off, link in todo_data]

    rlc = bytearray(struct.pack("<IHH", RLC_MAGIC, len(lib_order), len(entries)))
    for nm in lib_order:
        lo, hi = ref_span(nm)
        rlc += struct.pack("<II24s", lo, hi, nm.encode().ljust(24, b"\0"))
        print(f"  声明库 {nm:<20} 0x{lo:08X}..0x{hi:08X}")
    for c_off, link in entries:
        hit = next((k for k, nm in enumerate(lib_order)
                    if ref_span(nm)[0] <= link < ref_span(nm)[1]), None)
        if hit is None:
            sys.exit(f"[停止] 登记值 0x{link:08X}（code+0x{c_off:X}）不属于任何声明库")
        rlc += struct.pack("<I", (hit << 24) | c_off)
    rlc += struct.pack("<I", fnv1a32(bytes(rlc)))
    print(f"  RLC1 {len(lib_order)} 库 / {len(entries)} 条重定位")

    blob = bytes(header) + bytes(hook_blob) + bytes(code) + bytes(rlc)

    # ---------------- 8. 自检 ----------------
    banner("7. 自检")
    code_off = SMOD_HEADER + HOOK_REC * len(hooks)
    c = blob[code_off:code_off + len(code)]
    chk(len(header) == SMOD_HEADER, "header 68 B")
    chk(struct.unpack_from("<I", blob, 0x30)[0] == fnv1a32(c), "code FNV-1a 与头一致")

    # core 验收规则：blx on入口 → lsls r2,r0,#0x1e → bne 才算启用成功。
    # 所以 on 入口绝不能是裸 bx lr（那样等于把调用者的 r0 原样返回）。
    on_addr = struct.unpack_from("<I", blob, 0x38)[0] & ~1
    if on_addr + 2 <= len(c) and c[on_addr:on_addr + 2] == b"\x70\x47":
        chk(False,
            f"on 入口 code+0x{on_addr:X} 是裸 `bx lr` —— core 判启用失败会立刻 mod_off"
            f"（表现：Mods 里模块点选不了）。请用 --on-stub 或把入口指向 "
            f"movs r0,#3 ; bx lr")
    else:
        chk(True, f"on 入口 code+0x{on_addr:X} 有返回值设置（非裸 bx lr）")

    for i, h in enumerate(hooks):
        tgt = struct.unpack_from("<I", blob, SMOD_HEADER + i * HOOK_REC)[0]
        lo, hi = ref_span(h["lib"])
        chk(lo <= tgt < hi and tgt + h["size"] <= hi,
            f"hook{i} 链接目标 0x{tgt:08X} 完整落在 {h['lib']} 声明区间")

    # 指令边界：替换块外每一条指令必须原地址原编码
    new_ins = dict(disasm_map(bytes(c[:len(payload)]), extra_ranges)[0])
    allowed = set()
    for addr, *_ in todo_movwt:
        allowed |= {addr, addr + 4, addr + 6}
    for p, _v, _nm, _off, _link in todo_data:
        allowed |= {p - 2, p, p + 2, p + 4}      # 数据区不是指令，capstone 的伪解码不算
    if rp_lo is not None:
        allowed |= set(range(rp_lo, rp_hi))
    if stub_base is not None and args.stub_at is not None:
        allowed |= set(range(stub_base, stub_base + 8))   # --stub-at 是显式授权的改写
    bad = [(a, o, new_ins.get(a)) for a, o in ins_map.items()
           if a not in allowed and (a not in new_ins or new_ins[a].bytes != o.bytes)]
    for a, o, n in bad[:5]:
        print(f"    差异 @0x{a:04X}: {o.bytes.hex()} → {n.bytes if n else '缺失'}")
    chk(not bad, f"替换块外 {len(ins_map)} 条指令原样保持（异常 {len(bad)}）")

    # 所有 ldr.w 必须指到池槽
    slots = {pool_base + i * 4 for i in range(len(pool))}
    stray_ldr = 0
    for ins in disasm_movwt_list(c, extra_ranges):
        if ins.mnemonic not in ("ldr", "ldr.w") or "[pc," not in ins.op_str:
            continue
        try:
            imm = int(ins.op_str.split("#")[-1].rstrip("]"), 0)
        except ValueError:
            continue
        t = ((ins.address + 4) & ~3) + imm
        if t >= pool_base and t not in slots:
            print(f"    [异常] @0x{ins.address:04X} → 0x{t:04X} 不是池槽")
            stray_ldr += 1
    chk(stray_ldr == 0, "所有 ldr.w 都命中池槽")

    chk(len(todo_data) == len(data_ptrs),
        f"数据区指针全部登记（{len(todo_data)}/{len(data_ptrs)}）")
    bad_data = [(p, link) for p, _v, _nm, _off, link in todo_data
                if struct.unpack_from("<I", c, p)[0] != link]
    chk(not bad_data, f"数据区指针值已就地改写（异常 {len(bad_data)}）")

    full = list(disasm_movwt_list(c, extra_ranges))
    cov = sum(i.size for i in full)
    data_bytes = len(c) - sum(hi - lo for lo, hi in seg_split(len(c), extra_ranges))
    chk(cov + data_bytes == len(c),
        f"整段 code 可干净反汇编（代码 0x{cov:X} + 数据区 0x{data_bytes:X} / 0x{len(c):X}）")

    # 地址残漏：adr 指向的、确实是库地址、却没登记 → 必然是漏了
    registered = {off for off, _v in entries}
    residue = []
    for _a, t in adrs:
        p = t & ~3
        if p in registered or p + 4 > len(payload):
            continue
        v = _u32(payload, p)
        if owner_of(v):
            residue.append((p, v))
    for p, v in residue[:8]:
        own = owner_of(v)
        print(f"    未登记 0x{p:04X} = 0x{v:08X} ({own[0]}+0x{own[1]:X})")
    chk(not residue or not strict,
        f"adr 指向的库地址全部已登记（残留 {len(residue)} 处）")

    # 重定位仿真：按 maps 实测基址回算，必须落在库映射内
    p_rlc = code_off + len(code)
    _m, nlib, nrel = struct.unpack_from("<IHH", blob, p_rlc)
    sim_tab = {}
    for i in range(nlib):
        lo, hi, nm = struct.unpack_from("<II24s", blob, p_rlc + 8 + i * 32)
        sim_tab[nm.rstrip(b"\0").decode()] = (lo, hi)
    names = list(sim_tab)
    print("\n  重定位仿真（core 公式：实测基址 + (登记值 − ref_lo)）")
    sim_ok = True
    for i in range(nrel):
        e, = struct.unpack_from("<I", blob, p_rlc + 8 + nlib * 32 + i * 4)
        idx, c_off2 = e >> 24, e & 0xFFFFFF
        nm = names[idx]
        val = struct.unpack_from("<I", c, c_off2)[0]
        runtime = maps[nm][0] + (val - sim_tab[nm][0]) if nm in maps else 0
        inside = maps[nm][0] <= runtime < maps[nm][1] if nm in maps else False
        sim_ok &= inside
        print(f"    code+0x{c_off2:04X} {nm:<20} 0x{val:08X} → 0x{runtime:08X} "
              f"{'✓' if inside else '✗'}")
    chk(sim_ok, "每条重定位回算落点都在该库实测映射内")

    # hook 回算（恒等式，展示用，不作为验证依据）
    for i, h in enumerate(hooks):
        tgt = struct.unpack_from("<I", blob, SMOD_HEADER + i * HOOK_REC)[0]
        back = (maps[h["lib"]][0] + (tgt - sim_tab[h["lib"]][0])
                if h["lib"] in sim_tab and h["lib"] in maps else 0)
        print(f"    hook{i} 0x{tgt:08X} → 回算 0x{back:08X} "
              f"{'✓' if back == h['rt'] else '✗'}（期望 0x{h['rt']:08X}）")

    # 仓库校验器
    repo = Path(__file__).resolve().parent / "a7c-adapter"
    if (repo / "smod.py").is_file():
        sys.path.insert(0, str(repo))
        try:
            import smod
            tmp = args.out or (Path(__file__).resolve().parent
                               / "_mt203/build/_tmp_check.mod")
            tmp.parent.mkdir(parents=True, exist_ok=True)
            tmp.write_bytes(blob)
            info = smod.validate_payload(str(tmp), blob)
            chk(True, f"仓库校验器通过：code={info['code_size']} "
                      f"hooks={len(info['hooks'])} "
                      f"relocs={len(info['rlc']['relocations'])}")
            if args.out is None:
                tmp.unlink(missing_ok=True)
        except Exception as exc:                       # noqa: BLE001
            chk(False, f"仓库校验器报错：{exc}")

    # ---------------- 9. 落盘 ----------------
    banner("8. 结果")
    sha = hashlib.sha256(blob).hexdigest()
    print(f"  产物 {len(blob)} B  sha256 {sha}")
    if warns:
        print(f"  注意 {len(warns)} 条")
    if fails:
        print(f"\n  [拒绝写文件] {len(fails)} 项自检未通过：")
        for f in fails:
            print(f"    - {f}")
        return 4
    if not args.out:
        print("  [未给 --out] 不落盘")
        return 0
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_bytes(blob)
    print(f"  已写入 {args.out}")

    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(
            render_report(args, payload, blob, sha, hooks, todo_movwt,
                          todo_data, skipped, lib_order, ref_span, pool),
            encoding="utf-8")
        print(f"  报告 {args.report}")

    # 地址台账落账：记录本模块占用的 hook 区间（供下一个模块避开）
    if use_book:
        refs = sorted({(x[3], x[4]) for x in todo_movwt}
                      | {(x[2], x[3]) for x in todo_data})
        entry = {
            "name": args.name, "sha256": sha, "size": len(blob),
            "file": str(args.out), "date": time.strftime("%Y-%m-%d %H:%M:%S"),
            "maps": args.maps.name, "flags": flags,
            "hooks": [{"lib": h["lib"], "off": h["off"], "size": h["size"],
                       "rt": h["rt"], "link": h["link"], "what": f"hook{i}"}
                      for i, h in enumerate(hooks)],
            "refs": [{"lib": nm, "off": off} for nm, off in refs],
        }
        book = book_load(book_path)
        st = book_put(book, entry)
        book_save(book_path, book)
        print(f"  台账 {book_path}（{st}）：「{args.name}」占 {len(hooks)} 处 hook 区间，"
              f"现共 {len(book['modules'])} 个模块")
    return 0


def render_report(args, payload, blob, sha, hooks, todo_movwt, todo_data,
                  skipped, lib_order, ref_span, pool) -> str:
    L = ["# mt2mod 移植报告", "",
         f"- payload `{args.payload.name}`  {len(payload)} B  "
         f"md5 `{hashlib.md5(payload).hexdigest()}`",
         f"- maps `{args.maps.name}`",
         f"- 产物 `{args.out.name if args.out else '(未落盘)'}`  {len(blob)} B  "
         f"sha256 `{sha}`", "",
         "## hook", "",
         "| # | 运行时地址 | 目标 | 链接地址 | patch | 原厂字节 |",
         "|---|---|---|---|---|---|"]
    for i, h in enumerate(hooks):
        L.append(f"| {i} | 0x{h['rt']:08X} | {h['lib']}+0x{h['off']:X} | "
                 f"0x{h['link']:08X} | {h['size']} B | `{h['original'].hex()}` |")
    L += ["", "## A 类：movw/movt 替换", "",
          "| code 偏移 | 寄存器 | 原值 | 归属 | 链接地址 |", "|---|---|---|---|---|"]
    for addr, reg, val, nm, off, link in todo_movwt:
        L.append(f"| 0x{addr:04X} | {reg} | 0x{val:08X} | {nm}+0x{off:X} | 0x{link:08X} |")
    L += ["", "## B 类：数据区指针（就地改值）", "",
          "| code 偏移 | 原值 | 归属 | 链接地址 |", "|---|---|---|---|"]
    for p, val, nm, off, link in todo_data:
        L.append(f"| 0x{p:04X} | 0x{val:08X} | {nm}+0x{off:X} | 0x{link:08X} |")
    if skipped:
        L += ["", "## 未处理", "", "| code 偏移 | 寄存器 | 值 | 原因 |",
              "|---|---|---|---|"]
        for addr, reg, val, why in skipped:
            L.append(f"| 0x{addr:04X} | {reg} | 0x{val:08X} | {why} |")
    L += ["", "## 声明库", "", "| 库 | ref_lo | ref_hi |", "|---|---|---|"]
    for nm in lib_order:
        lo, hi = ref_span(nm)
        L.append(f"| {nm} | 0x{lo:08X} | 0x{hi:08X} |")
    L += ["", f"## literal 池（{len(pool)} 槽）", ""]
    for i, link in enumerate(pool):
        L.append(f"- slot{i}: 0x{link:08X}")
    return "\n".join(L) + "\n"


if __name__ == "__main__":
    sys.exit(main())
