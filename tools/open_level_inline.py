"""解开 0x844B0E / 0x845D78 两个内联点，并解析它们调用的 PLT 桩属于哪个符号。只读。"""
import struct, bisect, collections
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_ARM

VU2 = r"D:\fw203\level_histo\a7c-dualhud\fw\viewUnified2.so"
d = open(VU2, "rb").read()
T_OFF, T_LEN = 0x189D88, 0x6F8370
text = d[T_OFF:T_OFF + T_LEN]
mdT = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
mdA = Cs(CS_ARCH_ARM, CS_MODE_ARM)

# --- 节表 / 符号
e_shoff = struct.unpack_from("<I", d, 0x20)[0]
ent_sz = struct.unpack_from("<H", d, 0x2E)[0]
num = struct.unpack_from("<H", d, 0x30)[0]
si = struct.unpack_from("<H", d, 0x32)[0]
secs = []
for i in range(num):
    f = struct.unpack_from("<IIIIIIIIII", d, e_shoff + i * ent_sz)
    secs.append(dict(name=f[0], typ=f[1], flags=f[2], addr=f[3], off=f[4], size=f[5], entsize=f[9]))
strt = secs[si]["off"]
for s in secs:
    o = strt + s["name"]
    s["nm"] = d[o:d.index(b"\0", o)].decode(errors="replace")
S = {s["nm"]: s for s in secs}
ds, st = S[".dynsym"], S[".dynstr"]

syms = []
for i in range(ds["size"] // ds["entsize"]):
    b = ds["off"] + i * ds["entsize"]
    nm, val, size, info, oth, shndx = struct.unpack_from("<IIIBBH", d, b)
    o = st["off"] + nm
    syms.append((val & ~1, d[o:d.index(b"\0", o)].decode(errors="replace"), size, info & 0xF, shndx))

# --- PLT 桩：按 ARM 解码，算 GOT 地址 -> 符号
got2sym = {}
rel = S[".rel.plt"]
for i in range(rel["size"] // 8):
    off, info = struct.unpack_from("<II", d, rel["off"] + i * 8)
    sidx, rtyp = info >> 8, info & 0xFF
    if sidx < len(syms):
        got2sym[off] = syms[sidx][1]

stub2sym = {}
p_off, p_len = S[".plt"]["off"], S[".plt"]["size"]
i = p_off
while i < p_off + p_len:
    ins = list(mdA.disasm(d[i:i + 16], i))
    if len(ins) >= 3 and ins[0].mnemonic == "add" and ins[1].mnemonic == "add" and ins[2].mnemonic.startswith("ldr"):
        try:
            a1 = int(ins[0].op_str.split("#")[1], 0)
            a2 = int(ins[1].op_str.split("#")[1], 0)
            a3 = int(ins[2].op_str.split("#")[1].split("]")[0], 0)
            got = (i + 8) + a1 + a2 + a3
            if got in got2sym:
                stub2sym[i] = (got2sym[got], got)
        except Exception:
            pass
    i += 4
print("解析出 PLT 桩 %d 个" % len(stub2sym))

# 加 Thumb 侧 veneer（bx pc; nop + ARM 桩）：用 b.w 目标反查
def blt(h1, h2, addr):
    if (h1 & 0xF800) != 0xF000 or (h2 & 0xE000) != 0xE000:
        return None
    s = (h1 >> 10) & 1; i10 = h1 & 0x3FF; j1 = (h2 >> 13) & 1; j2 = (h2 >> 11) & 1
    i1 = 1 - (j1 ^ s); i2 = 1 - (j2 ^ s)
    imm = (s << 24) | (i1 << 23) | (i2 << 22) | (i10 << 12) | (((h2 & 0x7FF) if h2 & 0x1000 else (h2 & 0x3FE)) << 1)
    if s:
        imm -= 1 << 25
    return (addr + 4 + imm) & 0xFFFFFFFF


def who(call_target):
    """把 Thumb 侧 blx 目标解析成符号：可能是 veneer（bx pc）或 ARM 桩本身。"""
    if call_target in stub2sym:
        return stub2sym[call_target][0]
    b = d[call_target:call_target + 4]
    if b[:2] == b"\x78\x47":  # bx pc
        # 跳到 call_target+4 的 ARM 桩
        for cand in (call_target + 4, call_target + 8):
            if cand in stub2sym:
                return stub2sym[cand][0]
            # ARM 桩可能不从 +4 开始，向上找 4 字节对齐
    for cand in range(call_target, call_target + 12, 2):
        if cand in stub2sym:
            return stub2sym[cand][0]
    return None


def dump(addr, ln, title):
    print()
    print("=== %s  [%#x, %d B] ===" % (title, addr, ln))
    for ins in mdT.disasm(d[addr:addr + ln], addr):
        note = ""
        if ins.mnemonic in ("bl", "blx") and ins.op_str.startswith("#"):
            try:
                t = int(ins.op_str[1:], 0)
                s = who(t)
                if s:
                    note = "   -> %s" % s
            except Exception:
                pass
        print("  %08x: %-8s %s%s" % (ins.address, ins.mnemonic, ins.op_str, note))


dump(0x844B0E, 0x1E0, "内联点① 0x844B0E")
dump(0x845D78, 0xB0, "内联点② 0x845D78")

# 谁调用这两个
callers = collections.defaultdict(list)
for i in range(0, len(text) - 4, 2):
    h1 = struct.unpack_from("<H", text, i)[0]
    if (h1 & 0xF800) != 0xF000:
        continue
    h2 = struct.unpack_from("<H", text, i + 2)[0]
    t = blt(h1, h2, T_OFF + i)
    if t in (0x844B0E, 0x845D78):
        callers[t].append(T_OFF + i)
print()
for f in (0x844B0E, 0x845D78):
    print("%#x 的调用点: %s" % (f, [hex(x) for x in callers.get(f, [])]))