"""第八遍：在两个库里找 WaterLeveling / DigitalLevel 相关符号，并统计真实 BL 调用点。只读。"""
import struct, collections

LIBS = {
    "viewUnified2.so": r"D:\fw203\level_histo\a7c-dualhud\fw\viewUnified2.so",
    "libObj.so": r"D:\fw203\level_histo\a7c-dualhud\fw\libObj.so",
}
PAT = ("WaterLeveling", "DigitalLevel", "OrientationRoll", "IconLevelBar")


def sections(d):
    e_shoff = struct.unpack_from("<I", d, 0x20)[0]
    ent = struct.unpack_from("<H", d, 0x2E)[0]
    num = struct.unpack_from("<H", d, 0x30)[0]
    si = struct.unpack_from("<H", d, 0x32)[0]
    out = []
    for i in range(num):
        b = e_shoff + i * ent
        f = struct.unpack_from("<IIIIIIIIII", d, b)
        out.append(dict(name=f[0], typ=f[1], flags=f[2], addr=f[3], off=f[4], size=f[5], entsize=f[9]))
    strtab = out[si]["off"]
    for s in out:
        o = strtab + s["name"]
        s["nm"] = d[o:d.index(b"\0", o)].decode(errors="replace")
    return out


def dynsyms(d):
    sec = {s["nm"]: s for s in sections(d)}
    ds, st = sec[".dynsym"], sec[".dynstr"]
    res = []
    for i in range(ds["size"] // ds["entsize"]):
        b = ds["off"] + i * ds["entsize"]
        nm, val, size, info, other, shndx = struct.unpack_from("<IIIBBH", d, b)
        o = st["off"] + nm
        name = d[o:d.index(b"\0", o)].decode(errors="replace")
        res.append((val & ~1, name, size, info & 0xF, shndx))
    return res, sec


def bl_sites(d, sec, targets):
    t = sec[".text"]
    off, size, vaddr = t["off"], t["size"], t["addr"]
    cnt = collections.defaultdict(list)

    def target(hw1, hw2, addr):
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

    buf = d[off:off+size]
    for i in range(0, len(buf) - 4, 2):
        hw1 = struct.unpack_from("<H", buf, i)[0]
        if (hw1 & 0xF800) != 0xF000:
            continue
        hw2 = struct.unpack_from("<H", buf, i + 2)[0]
        a = target(hw1, hw2, vaddr + i)
        if a in targets:
            cnt[a].append(vaddr + i)
    return cnt


for lib, path in LIBS.items():
    d = open(path, "rb").read()
    syms, sec = dynsyms(d)
    print("=" * 70)
    print(lib, "  .text: addr=%#x off=%#x size=%#x" % (sec[".text"]["addr"], sec[".text"]["off"], sec[".text"]["size"]))
    hits = [s for s in syms if any(p in s[1] for p in PAT)]
    print("相关符号 %d 个:" % len(hits))
    targets = {}
    for val, name, size, typ, shndx in hits:
        print("   %#08x  %-62s size=%d type=%d shndx=%d" % (val, name, size, typ, shndx))
        if typ == 2 and shndx != 0:
            targets[val] = name
    if targets:
        cnt = bl_sites(d, sec, set(targets))
        print("  --- 库内 BL 调用统计 ---")
        for a, name in targets.items():
            sites = cnt.get(a, [])
            print("   %#08x %-58s %3d 点 %s" % (a, name[:58], len(sites), [hex(x) for x in sites[:6]]))
    print()