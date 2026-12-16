"""viewUnified2.so 的 ARM PLT 桩 <-> 符号 解析（2026-12-15 定案版）。

用法:
  python tools\plt_resolve.py --elf fw\viewUnified2.so --sym _ZN15ViewBaseProduct17UserGetLayoutModeEi
  python tools\plt_resolve.py --elf fw\viewUnified2.so --self-test

要点（吃过两次亏，见 KNOWN_BUGS B82/B86）:
  * PLT 是 ARM 模式 12 字节项: add ip,pc,#hi  /  add ip,ip,#lo  /  ldr pc,[ip,#off]
  * 两个 add 的立即数是 ARM "modified immediate"（8 位 + 2*rot 右旋），不是 12 位线性值
  * 第三条 ldr 的 U 位有两种：U=1 编码 0xE5BCFxxx（加偏移），U=0 编码 0xE59CFxxx（减偏移）
    只匹配 0xE59CF000 会漏掉全部 U=1 项（这是 B86 的成因）
  * 必须用已知答案做正例: Check_PAS_WaterLeveling 的桩 = 0x185E88, GOT = 0xB85A3C
"""
import argparse
import struct
import sys


def load(path):
    return open(path, "rb").read()


def sections(d):
    e_shoff = struct.unpack_from("<I", d, 0x20)[0]
    es = struct.unpack_from("<H", d, 0x2E)[0]
    n = struct.unpack_from("<H", d, 0x30)[0]
    si = struct.unpack_from("<H", d, 0x32)[0]
    raw = [struct.unpack_from("<IIIIIIIIII", d, e_shoff + i * es) for i in range(n)]
    st = raw[si][4]

    def nm(i):
        o = st + raw[i][0]
        return d[o:d.index(b"\0", o)].decode()

    return {nm(i): raw[i] for i in range(n)}


def dynsyms(d, S):
    ds, strt = S[".dynsym"], S[".dynstr"]
    out = []
    for i in range(ds[5] // ds[9]):
        b = ds[4] + i * ds[9]
        nmm, v = struct.unpack_from("<II", d, b)
        o = strt[4] + nmm
        out.append(d[o:d.index(b"\0", o)].decode(errors="replace"))
    return out


def aimm(w):
    imm8 = w & 0xFF
    rot = ((w >> 8) & 0xF) * 2
    if rot == 0:
        return imm8
    return ((imm8 >> rot) | (imm8 << (32 - rot))) & 0xFFFFFFFF


def plt_map(d, S, syms):
    rel = S[".rel.plt"]
    g2s = {}
    for i in range(rel[5] // 8):
        off, info = struct.unpack_from("<II", d, rel[4] + i * 8)
        if (info >> 8) < len(syms):
            g2s[off] = syms[info >> 8]
    p0, p1 = S[".plt"][4], S[".plt"][4] + S[".plt"][5]
    stub = {}
    p = p0
    while p + 12 <= p1:
        w0, w1, w2 = struct.unpack_from("<III", d, p)
        if (w0 & 0xFFFFF000) == 0xE28FC000 and (w1 & 0xFFFFF000) == 0xE28CC000:
            m2 = w2 & 0xFFFFF000
            if m2 in (0xE5BCF000, 0xE59CF000):
                base = ((p + 8) + aimm(w0) + aimm(w1)) & 0xFFFFFFFF
                g = (base + (w2 & 0xFFF)) if m2 == 0xE5BCF000 else (base - (w2 & 0xFFF))
                g &= 0xFFFFFFFF
                if g in g2s:
                    stub[p] = g2s[g]
        p += 4
    return stub, g2s


def bl_calls(d, S, target):
    t_off, t_len = S[".text"][4], S[".text"][5]
    out = []
    for k in range(0, t_len - 4, 2):
        h1, h2 = struct.unpack_from("<HH", d, t_off + k)
        if (h1 & 0xF800) != 0xF000 or (h2 & 0xE000) != 0xE000:
            continue
        s = (h1 >> 10) & 1
        i10 = h1 & 0x3FF
        j1 = (h2 >> 13) & 1
        j2 = (h2 >> 11) & 1
        i1 = 1 - (j1 ^ s)
        i2 = 1 - (j2 ^ s)
        imm = (s << 24) | (i1 << 23) | (i2 << 22) | (i10 << 12)
        imm |= ((h2 & 0x7FF) if h2 & 0x1000 else (h2 & 0x3FE)) << 1
        if s:
            imm -= 1 << 25
        if ((t_off + k + 4 + imm) & 0xFFFFFFFF) == target:
            out.append(t_off + k)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--elf", default=r"fw\viewUnified2.so")
    ap.add_argument("--sym")
    ap.add_argument("--self-test", action="store_true")
    a = ap.parse_args()
    d = load(a.elf)
    S = sections(d)
    syms = dynsyms(d, S)
    stub, g2s = plt_map(d, S, syms)

    ok = True
    if a.self_test or a.sym:
        check = "_Z23Check_PAS_WaterLevelingPN2ux6wgtsys6WidgetE"
        g = next((k for k, v in g2s.items() if v == check), None)
        st = [k for k, v in stub.items() if v == check]
        good = (g == 0xB85A3C and st and st[0] == 0x185E88)
        print("自检 Check_PAS_WaterLeveling: GOT=%s 桩=%s  %s"
              % (hex(g) if g else None, [hex(x) for x in st], "OK" if good else "失败"))
        ok = ok and bool(good)
        if not ok:
            print("自检不过，后续结果不可信", file=sys.stderr)
            return 2

    if a.sym:
        sts = [k for k, v in stub.items() if v == a.sym]
        print("%s\n  桩: %s" % (a.sym, [hex(x) for x in sts]))
        for s in sts:
            cs = bl_calls(d, S, s)
            print("  调用点 %d 个: %s" % (len(cs), [hex(x) for x in cs]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())