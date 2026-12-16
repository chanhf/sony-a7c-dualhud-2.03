"""把 .plt 桩 / vtable 槽映射回符号，并列出目标符号的所有调用点。

三种调用口径必须同时给（只查其中一种会得出"死代码"的假结论）：

  1) 直接调用：bl/blx <函数地址>          —— 只覆盖同模块内的直接调用
  2) PLT 调用：bl/blx <PLT 桩>            —— 导出符号的常规走法，桩再跳 GOT
  3) vtable 槽：.data.rel.ro 里的重定位槽 —— 虚函数，静态无法枚举调用点，只能给槽数

用法：
  python callers.py --elf fw/viewUnified2.so --sym _ZN15ViewBaseProduct17UserGetLayoutModeEi
  python callers.py --elf fw/viewUnified2.so --sym ... --ctx 6
  python callers.py --elf fw/viewUnified2.so --selftest

实现要点（都是踩过的坑）：
  * PLT 桩用原始指令字解码，不依赖反汇编器的寄存器别名（capstone 把 r12 印成 ip）。
  * BL/BLX 用原始编码解码：BLX 的 hw2 低位是 imm10H（10 位），不是 imm11；
    掩码必须写 (hw2 & 0xC000)==0xC000，再用 bit12 区分 BL/BLX —— 写成 0xD000 会漏掉全部 BLX。
  * 符号扩展：if S: imm -= 1<<25（不是 1<<26，也不是 1<<24）。
  * 自检不通过就以非零码退出，不允许用它的"0"下结论。
"""
import argparse
import struct
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB
from elftools.elf.elffile import ELFFile

_MD_THUMB = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
_MD_ARM = Cs(CS_ARCH_ARM, CS_MODE_ARM)


# ---------------------------------------------------------------- ELF 读取

def va_to_off(elf, va):
    for seg in elf.iter_segments():
        if seg["p_type"] != "PT_LOAD":
            continue
        if seg["p_vaddr"] <= va < seg["p_vaddr"] + seg["p_filesz"]:
            return seg["p_offset"] + (va - seg["p_vaddr"])
    return None


def read(elf, f, va, n):
    off = va_to_off(elf, va)
    if off is None:
        return b""
    f.seek(off)
    return f.read(n)


# ---------------------------------------------------------------- PLT 桩

def _ror(v, n):
    return ((v >> n) | (v << (32 - n))) & 0xFFFFFFFF


def _add_imm(w, mask):
    """ARM `add Rd, Rn, #imm` 的立即数；mask 用来锁定 Rd/Rn。"""
    if (w & 0xFFFFF000) != mask:
        return None
    imm8 = w & 0xFF
    rot = ((w >> 8) & 0xF) * 2
    return _ror(imm8, rot) if rot else imm8


def _ldr_pc_off(w):
    """ARM `ldr pc, [ip, #off]!` 的偏移（带符号）。"""
    if (w & 0xFFFFF000) != 0xE5BCF000:
        return None
    off = w & 0xFFF
    return off if (w >> 23) & 1 else -off


def plt_stubs(elf, f):
    """stub 地址 -> GOT 槽地址。逐 4 字节对齐解码 ARM veneer。"""
    plt = elf.get_section_by_name(".plt")
    if plt is None:
        return {}
    base, size = plt["sh_addr"], plt["sh_size"]
    blob = read(elf, f, base, size)
    out = {}
    for off in range(0, len(blob) - 12, 4):
        w1, w2, w3 = struct.unpack_from("<III", blob, off)
        i1 = _add_imm(w1, 0xE28FC000)          # add ip, pc, #imm
        if i1 is None:
            continue
        ip = (base + off + 8) + i1
        i2 = _add_imm(w2, 0xE28CC000)          # add ip, ip, #imm
        if i2 is not None:
            ip += i2
            delta = _ldr_pc_off(w3)
        else:
            delta = _ldr_pc_off(w2)
        if delta is None:
            continue
        out[base + off] = ip + delta
    return out


# ---------------------------------------------------------------- 符号槽

def sym_slots(elf, name):
    """.rel.plt / .rel.dyn 里指向该符号的所有槽：[(slot, 段名, 重定位类型)]"""
    dyn = elf.get_section_by_name(".dynsym")
    out = []
    for sec_name in (".rel.plt", ".rel.dyn"):
        sec = elf.get_section_by_name(sec_name)
        if sec is None:
            continue
        for r in sec.iter_relocations():
            s = dyn.get_symbol(r["r_info_sym"])
            if s is not None and s.name == name:
                out.append((r["r_offset"], sec_name, r["r_info_type"]))
    return out


def section_of(elf, va):
    for s in elf.iter_sections():
        if s["sh_addr"] and s["sh_addr"] <= va < s["sh_addr"] + s["sh_size"]:
            return s.name
    return "?"


# ---------------------------------------------------------------- BL/BLX 扫描

def iter_calls(blob, base):
    """产出 (地址, 目标, 种类)。覆盖 Thumb-2 BL/BLX 与 ARM BL/BLX。"""
    n = len(blob)
    for off in range(0, n - 4, 2):
        h1, h2 = struct.unpack_from("<HH", blob, off)
        if (h1 & 0xF800) == 0xF000 and (h2 & 0xC000) == 0xC000:
            s = (h1 >> 10) & 1
            imm10 = h1 & 0x3FF
            j1 = (h2 >> 13) & 1
            j2 = (h2 >> 11) & 1
            is_blx = ((h2 >> 12) & 1) == 0
            i1 = (~(j1 ^ s)) & 1
            i2 = (~(j2 ^ s)) & 1
            if is_blx:
                # BLX(imm)：hw2 = 11 J1 0 J2 imm10H:0，imm10H 取 hw2[10:1]
                # （实测：取 hw2[9:0] 再 <<2 会整体偏 0x200+）
                imm10h = (h2 >> 1) & 0x3FF
                imm = (s << 24) | (i1 << 23) | (i2 << 22) | (imm10 << 12) | (imm10h << 2)
                tgt = ((base + off + 4) & ~3) + imm
            else:
                imm11 = h2 & 0x7FF
                imm = (s << 24) | (i1 << 23) | (i2 << 22) | (imm10 << 12) | (imm11 << 1)
                tgt = (base + off + 4) + imm
            if s:
                tgt -= 1 << 25
            yield base + off, tgt, ("BLX" if is_blx else "BL")
    for off in range(0, n - 4, 4):
        w = struct.unpack_from("<I", blob, off)[0]
        if (w & 0xFE000000) == 0xFA000000:            # BLX(imm)
            imm = w & 0xFFFFFF
            if imm & 0x800000:
                imm -= 1 << 24
            yield base + off, (base + off + 8) + (imm << 2) + (((w >> 24) & 1) << 1), "ARM_BLX"
        elif (w & 0x0F000000) == 0x0B000000:          # BL
            imm = w & 0xFFFFFF
            if imm & 0x800000:
                imm -= 1 << 24
            yield base + off, (base + off + 8) + (imm << 2), "ARM_BL"


def _verify(blob, base, addr, tgt):
    """用 capstone 确认该处确实是一条 bl/blx 且目标一致。返回 (是否通过, 目标)。"""
    chunk = blob[addr - base:addr - base + 4]
    for md in (_MD_THUMB, _MD_ARM):
        ins = list(md.disasm(chunk, addr))
        if ins and ins[0].mnemonic in ("bl", "blx") and ins[0].op_str.startswith("#"):
            got = int(ins[0].op_str[1:], 0)
            return (got & ~1) == (tgt & ~1), got
    return False, None


def call_sites(elf, f, targets, verify=True):
    """targets: {目标地址: 标签}。返回 ({标签: [(地址, 种类)]}, 被丢弃的假阳性数)

    线性扫描会把 .text 开头的 ARM 代码误当成 Thumb BL/BLX，所以每个命中都用
    capstone 复核一遍，只保留复核通过的。
    """
    text = elf.get_section_by_name(".text")
    blob = read(elf, f, text["sh_addr"], text["sh_size"])
    base = text["sh_addr"]
    hits = {lab: [] for lab in targets.values()}
    norm = {}
    for t, lab in targets.items():
        norm.setdefault(t & ~1, lab)
    # GOT 槽 → PLT 桩：调用点打的是桩地址，不是 GOT 槽，必须换算
    got2stub = {}
    for stub, got in plt_stubs(elf, f).items():
        got2stub.setdefault(got & ~1, []).append(stub)
    for t, lab in list(targets.items()):
        for stub in got2stub.get(t & ~1, []):
            norm.setdefault(stub & ~1, lab)
    dropped = 0
    for addr, tgt, kind in iter_calls(blob, base):
        lab = norm.get(tgt & ~1)
        if lab is None:
            continue
        if verify:
            ok, _ = _verify(blob, base, addr, tgt)
            if not ok:
                dropped += 1
                continue
        hits[lab].append((addr, kind))
    return hits, dropped


# ---------------------------------------------------------------- 自检

def selftest(elf, f, verbose=True):
    """返回 (是否通过, 说明列表)。不通过就不许用本工具的"0"下结论。"""
    msgs, ok = [], True
    stubs = plt_stubs(elf, f)
    if not stubs:
        return False, ["PLT 桩解析为 0 —— 桩解码器坏了"]
    msgs.append("PLT 桩 %d 个" % len(stubs))

    # 1) 找一个已知走 PLT 的符号，必须数得出调用点
    probes = [
        "_ZN15ViewBaseProduct17UserGetLayoutModeEi",
        "_ZN12InputService26startOrientationRollNotifyEv",
    ]
    dyn = elf.get_section_by_name(".dynsym")
    names = {dyn.get_symbol(i).name for i in range(dyn.num_symbols())}
    found_any = False
    for pname in probes:
        if pname not in names:
            continue
        slots = [s for s, _, _ in sym_slots(elf, pname)]
        stub_addrs = [a for a, g in stubs.items() if g in slots]
        if not stub_addrs:
            msgs.append("  %s：GOT 槽 %s 没有对应桩" % (pname, [hex(s) for s in slots]))
            continue
        hits, dropped = call_sites(elf, f, {a: "stub" for a in stub_addrs})
        lst = hits["stub"]
        msgs.append("  %s：桩 %s 调用点 %d（丢弃假阳性 %d）"
                    % (pname, [hex(a) for a in stub_addrs], len(lst), dropped))
        if lst:
            found_any = True
        if pname.endswith("UserGetLayoutModeEi") and len(lst) < 100:
            ok = False
            msgs.append("  !! UserGetLayoutMode 调用点 < 100，与已知事实不符，判失败")

    if not found_any:
        ok = False
        msgs.append("  !! 没有任何一个探针符号数出调用点，BL/BLX 解码器坏了")

    # 2) 解码器整体自检：抽样与 capstone 对拍。
    #    线性扫描必然把 .text 开头的 ARM 代码误判成 Thumb BL/BLX，所以允许少量不一致；
    #    真正保证结果可信的是 call_sites 里的逐条复核（上面已丢弃假阳性）。
    text = elf.get_section_by_name(".text")
    blob = read(elf, f, text["sh_addr"], text["sh_size"])
    base = text["sh_addr"]
    checked = bad = 0
    for addr, tgt, kind in iter_calls(blob, base):
        if checked >= 400:
            break
        checked += 1
        good, _ = _verify(blob, base, addr, tgt)
        if not good:
            bad += 1
    msgs.append("解码器抽样对拍 %d 处，不一致 %d 处（应 < 5%%）" % (checked, bad))
    if checked and bad * 20 > checked:
        ok = False
        msgs.append("  !! 不一致率过高，解码器可疑")
    return ok, msgs


# ---------------------------------------------------------------- 主流程

def enclosing(elf, va):
    dyn = elf.get_section_by_name(".dynsym")
    best = None
    for i in range(dyn.num_symbols()):
        s = dyn.get_symbol(i)
        if s["st_info"]["type"] != "STT_FUNC" or not s["st_value"]:
            continue
        v = s["st_value"] & ~1
        if v <= va and (best is None or v > best[0]):
            best = (v, s.name, s["st_size"])
    return best


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--elf", required=True)
    ap.add_argument("--sym")
    ap.add_argument("--ctx", type=int, default=0)
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--no-selftest", action="store_true")
    a = ap.parse_args()

    f = open(a.elf, "rb")
    elf = ELFFile(f)

    if not a.no_selftest:
        ok, msgs = selftest(elf, f)
        print("自检 %s" % ("通过" if ok else "失败"))
        for m in msgs:
            print("  " + m)
        if not ok:
            print("!! 自检失败：本工具的计数不可信，不要据此下'无调用者'的结论")
            sys.exit(2)
        if a.selftest:
            return
    if not a.sym:
        ap.error("需要 --sym 或 --selftest")

    dyn = elf.get_section_by_name(".dynsym")
    sym = None
    for i in range(dyn.num_symbols()):
        s = dyn.get_symbol(i)
        if s.name == a.sym:
            sym = s
            break
    if sym is None:
        print("符号不存在")
        sys.exit(1)
    print("目标 %s  vaddr=%#010x size=%d" % (a.sym, sym["st_value"], sym["st_size"]))

    slots = sym_slots(elf, a.sym)
    by_sec = {}
    for s, sec, typ in slots:
        by_sec.setdefault(sec, []).append((s, typ))
    for sec, lst in by_sec.items():
        print("  %s 槽 %d 个：%s" % (sec, len(lst), [hex(s) for s, _ in lst[:8]]))
    vtbl = [s for s, sec, _ in slots if section_of(elf, s) == ".data.rel.ro"]
    if vtbl:
        print("  vtable 槽 %d 个（虚函数，静态无法枚举调用点）" % len(vtbl))

    stubs = plt_stubs(elf, f)
    targets = {}
    for s, sec, _ in slots:
        for a_stub, g in stubs.items():
            if g == s:
                targets[a_stub] = "PLT %#x" % a_stub
    func = sym["st_value"] & ~1
    targets[func] = "直接"
    hits, dropped = call_sites(elf, f, targets)
    if dropped:
        print("  （已丢弃 %d 处线性扫描假阳性）" % dropped)
    for lab, lst in hits.items():
        print("%s：调用点 %d 个" % (lab, len(lst)))
        for addr, kind in lst:
            enc = enclosing(elf, addr)
            where = "%s+%#x" % (enc[1], addr - enc[0]) if enc else "?"
            print("    %#010x %-8s ret=%#010x  in %s" % (addr, kind, addr + 4, where))
            if a.ctx:
                start = max(elf.get_section_by_name(".text")["sh_addr"], addr - a.ctx * 2)
                code = read(elf, f, start, (addr - start) + 16)
                md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
                for insn in md.disasm(code, start):
                    mark = "  <= call" if insn.address == addr else ""
                    print("       %#010x %-10s %-8s %s%s"
                          % (insn.address, insn.bytes.hex(), insn.mnemonic, insn.op_str, mark))


if __name__ == "__main__":
    main()
