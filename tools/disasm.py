# -*- coding: utf-8 -*-
"""disasm.py - ELF32 ARM disassembler / symbol resolver / PLT stub solver."""
import sys, struct, re
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB, CS_MODE_LITTLE_ENDIAN
from capstone.arm import ARM_OP_REG, ARM_OP_IMM, ARM_OP_MEM

class Elf:
    def __init__(self, path):
        self.path = path
        self.d = d = open(path, "rb").read()
        e_phoff = struct.unpack_from("<I", d, 0x1C)[0]
        e_phentsize, e_phnum = struct.unpack_from("<HH", d, 0x2A)
        e_shoff = struct.unpack_from("<I", d, 0x20)[0]
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", d, 0x2E)
        self.loads = []
        for i in range(e_phnum):
            p = struct.unpack_from("<IIIIIIII", d, e_phoff + i * e_phentsize)
            if p[0] == 1:
                self.loads.append(dict(off=p[1], vaddr=p[2], filesz=p[4], memsz=p[5]))
        raw = [struct.unpack_from("<IIIIIIIIII", d, e_shoff + i * e_shentsize) for i in range(e_shnum)]
        shst = raw[e_shstrndx][4]
        self.secs = {}
        for i in range(e_shnum):
            o = shst + raw[i][0]; nm = d[o:d.index(b"\0", o)].decode()
            if nm:
                self.secs[nm] = dict(addr=raw[i][3], off=raw[i][4], size=raw[i][5], entsz=raw[i][9])
        self.syms = []
        if ".dynsym" in self.secs:
            ds = self.secs[".dynsym"]; st = self.secs[".dynstr"]
            for i in range(ds["size"] // ds["entsz"]):
                nmo, val, sz, info, oth, shn = struct.unpack_from("<IIIBBH", d, ds["off"] + i * ds["entsz"])
                o = st["off"] + nmo
                nm = d[o:d.index(b"\0", o)].decode(errors="replace")
                if nm: self.syms.append((nm, val & ~1, sz, info >> 4, info & 0xF, val & 1))
        self.byaddr = {}
        for s in self.syms:
            if s[1]: self.byaddr.setdefault(s[1], s[0])
        self.got2sym = {}
        if ".rel.plt" in self.secs:
            rp = self.secs[".rel.plt"]; ds = self.secs[".dynsym"]; st = self.secs[".dynstr"]
            for i in range(rp["size"] // 8):
                off, info = struct.unpack_from("<II", d, rp["off"] + i * 8)
                idx = info >> 8
                if not idx: continue
                nmo = struct.unpack_from("<I", d, ds["off"] + idx * ds["entsz"])[0]
                o = st["off"] + nmo
                self.got2sym[off] = d[o:d.index(b"\0", o)].decode(errors="replace")

    def off(self, v):
        for L in self.loads:
            if L["vaddr"] <= v < L["vaddr"] + L["filesz"]:
                return L["off"] + (v - L["vaddr"])
        return None
    def read(self, v, n):
        o = self.off(v); return None if o is None else self.d[o:o+n]
    def u32(self, v):
        o = self.off(v); return None if o is None else struct.unpack_from("<I", self.d, o)[0]
    def u16(self, v):
        o = self.off(v); return None if o is None else struct.unpack_from("<H", self.d, o)[0]
    def name(self, addr):
        a = addr & ~1
        if a in self.byaddr: return self.byaddr[a], 0
        best = None
        for nm, val, sz, b, t, th in self.syms:
            if val and val <= a < val + max(sz, 4):
                if best is None or val > best[1]: best = (nm, val)
        return (best[0], a - best[1]) if best else (None, 0)

def cs_new(mode):
    c = Cs(CS_ARCH_ARM, (CS_MODE_THUMB if mode == "t" else CS_MODE_ARM) | CS_MODE_LITTLE_ENDIAN)
    c.detail = True; return c

def dis(e, start, length, mode="t"):
    return list(cs_new(mode).disasm(e.read(start, length), start))

def target(insn):
    for o in insn.operands:
        if o.type == ARM_OP_IMM: return o.imm
    return None

def fmt(e, insn):
    s = "%08x: %-8s %-26s" % (insn.address, insn.bytes.hex(), insn.mnemonic + " " + insn.op_str)
    m = insn.mnemonic
    if m.startswith("b") or m.startswith("cb"):
        t = target(insn)
        if t is not None:
            nm, d = e.name(t)
            s += "  ; %s%s" % (nm, "+%d" % d if d else "") if nm else "  ; %#x" % t
    elif m.startswith("bl") and not insn.operands:
        pass
    return s

def calls(e, start, length, mode="t", agg=None):
    agg = {} if agg is None else agg
    for insn in dis(e, start, length, mode):
        m = insn.mnemonic
        if not m.startswith("bl"): continue
        t = target(insn)
        if t is not None:
            nm, d = e.name(t)
            slot = e.got2sym.get(t)
            key = nm or (slot and ("<plt>" + slot)) or ("%#x" % t)
        else:
            key = "间接 blx " + insn.op_str
        agg.setdefault(key, []).append(insn.address)
    return agg

def stub(e, addr):
    """解析 12 字节 ARM PLT 桩，或 Thumb->ARM veneer(78 47 c0 46)。返回 (got槽, 符号)"""
    if e.u16(addr) == 0x4778 and e.u16(addr + 2) == 0x46C0:
        pc = addr + 4
    else:
        pc = addr
    ip = None
    for _ in range(6):
        ins = list(cs_new("a").disasm(e.read(pc, 4), pc))[0]
        m, ops = ins.mnemonic, ins.op_str.replace(" ", "")
        if m == "add" and ops.startswith("ip,pc,"):
            ip = pc + 8 + target(ins)
        elif m == "add" and ops.startswith("ip,ip,"):
            ip = (ip or 0) + target(ins)
        elif m == "ldr" and ops.startswith("pc,[ip"):
            disp = 0
            for o in ins.operands:
                if o.type == ARM_OP_MEM: disp = o.mem.disp
            slot = (ip or 0) + disp
            return slot, e.got2sym.get(slot)
        elif m in ("b", "b.w"):
            pc = target(ins); continue
        else:
            return None, "无法识别 %s %s @%#x" % (m, ins.op_str, pc)
        pc += 4
    return None, "步数用尽"

def main():
    e = Elf(sys.argv[1]); cmd = sys.argv[2]
    if cmd == "sym":
        rx = re.compile(sys.argv[3])
        for nm, val, sz, b, t, th in sorted(e.syms, key=lambda x: x[1]):
            if val and rx.search(nm): print("%#08x sz=%-5d %s%s" % (val, sz, nm, " [thumb]" if th else ""))
    elif cmd == "dis":
        for i in dis(e, int(sys.argv[3], 0), int(sys.argv[4], 0), sys.argv[5] if len(sys.argv) > 5 else "t"): print(fmt(e, i))
    elif cmd == "calls":
        agg = calls(e, int(sys.argv[3], 0), int(sys.argv[4], 0), sys.argv[5] if len(sys.argv) > 5 else "t")
        for k, v in sorted(agg.items(), key=lambda x: -len(x[1])):
            print("%-64s x%-3d %s" % (k, len(v), " ".join("%#x" % a for a in v[:8])))
    elif cmd == "stub":
        for a in sys.argv[3].split(","):
            slot, nm = stub(e, int(a, 0))
            print("桩 %-10s -> GOT %-10s -> %s" % (a, ("%#x" % slot) if slot else "?", nm))
    elif cmd == "xref":
        a = int(sys.argv[3], 0); mode = sys.argv[4] if len(sys.argv) > 4 else "t"
        ts = e.secs[".text"]; n = 0
        for insn in dis(e, ts["addr"], ts["size"], mode):
            t = target(insn)
            if t is not None and (t & ~1) == (a & ~1):
                print("%#x %s %s" % (insn.address, insn.mnemonic, insn.op_str)); n += 1
        print("共 %d 处" % n)
    elif cmd == "str":
        o = e.off(int(sys.argv[3], 0)); n = int(sys.argv[4], 0)
        print(e.d[o:o+n].hex(" "))
    else: print("未知命令")

if __name__ == "__main__":
    main()
