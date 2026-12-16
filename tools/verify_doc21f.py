"""第六遍：把两个真实分派函数的 id 列表整体 dump 出来（离线 tag 表等价物）。只读。"""
import struct, collections, bisect
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_LITTLE_ENDIAN

VU2 = r"D:\fw203\level_histo\a7c-dualhud\fw\viewUnified2.so"
d = open(VU2, "rb").read()
TEXT_OFF, TEXT_LEN = 0x189D88, 0x6F8370
text = d[TEXT_OFF:TEXT_OFF+TEXT_LEN]
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_LITTLE_ENDIAN)

KNOWN = {
    0xF7F44F5A: "VIEW 页2(直方图)",
    0x6A5E4C4C: "VIEW 页3(水平仪)",
    0x94C9CEA8: "ELEM 水平仪主体",
    0x70B9EA19: "ELEM 直方图",
    0x4D3782C6: "ELEM 水平仪配套",
    0xED8B542C: "ELEM 公共",
}


def rd(a):
    return struct.unpack_from("<I", d, a)[0]


def dump_ids(entry, end, title):
    print()
    print("=== %s  %#x .. %#x ===" % (title, entry, end))
    rows = []
    for ins in md.disasm(d[entry:end], entry):
        if ins.mnemonic.startswith("ldr") and "[pc" in ins.op_str:
            try:
                imm = int(ins.op_str.split("[pc, #")[1].split("]")[0].rstrip("!"), 0)
            except Exception:
                continue
            lit = ((ins.address + 4) & ~3) + imm
            if 0 <= lit <= len(d) - 4:
                val = rd(lit)
                rows.append((ins.address, lit, val))
    for a, lit, val in rows:
        tag = KNOWN.get(val, "")
        print("   %08x  lit@%08x = %08x  %s" % (a, lit, val, tag))
    return rows


def bl_scan():
    def bl_target(hw1, hw2, addr):
        if (hw1 & 0xF800) != 0xF000 or (hw2 & 0xE000) != 0xE000:
            return None
        s = (hw1 >> 10) & 1; imm10 = hw1 & 0x3FF
        j1 = (hw2 >> 13) & 1; j2 = (hw2 >> 11) & 1
        i1 = 1 - (j1 ^ s); i2 = 1 - (j2 ^ s)
        if hw2 & 0x1000:
            imm = (s << 24) | (i1 << 23) | (i2 << 22) | (imm10 << 12) | ((hw2 & 0x7FF) << 1)
        else:
            imm = (s << 24) | (i1 << 23) | (i2 << 22) | (imm10 << 12) | ((hw2 & 0x3FE) << 1)
        if s:
            imm -= 1 << 25
        return (addr + 4 + imm) & 0xFFFFFFFF

    sites = collections.defaultdict(list)
    for off in range(0, len(text) - 4, 2):
        hw1 = struct.unpack_from("<H", text, off)[0]
        if (hw1 & 0xF800) != 0xF000:
            continue
        hw2 = struct.unpack_from("<H", text, off + 2)[0]
        t = bl_target(hw1, hw2, TEXT_OFF + off)
        if t is not None:
            sites[t].append(TEXT_OFF + off)
    return sites


sites = bl_scan()
dump_ids(0x24ed30, 0x24edb0, "分派A：0x24EC9C 的 id 比较链")
dump_ids(0x28a178, 0x28a2e2, "分派B：0x28A178 的 id 比较链")
dump_ids(0x27ebf8, 0x27ec40, "映射：0x27EBF8 的返回值常量")

print()
for f in (0x24EC9C, 0x28A178, 0x27EBF8, 0x282724):
    print("调用 %#x 的 BL 点: %d  %s" % (f, len(sites.get(f, [])), [hex(x) for x in sites.get(f, [])[:10]]))