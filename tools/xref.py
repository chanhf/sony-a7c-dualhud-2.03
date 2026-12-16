# -*- coding: utf-8 -*-
"""xref.py - 按编码特征扫描 Thumb-2 分支指令，找指向给定地址的所有调用/跳转。
不用线性扫描，避免字面量池导致的错位。
用法: python tools\xref.py <so> 0xaddr1,0xaddr2 [--arm]
"""
import sys, struct
sys.path.insert(0, "tools")
from disasm import Elf, cs_new, target

def run(path, wants, mode="t"):
    e = Elf(path)
    ts = e.secs[".text"]
    buf = e.read(ts["addr"], ts["size"])
    base = ts["addr"]
    cs = cs_new(mode)
    hits = {w: [] for w in wants}
    n = len(buf)
    for off in range(0, n - 4, 2 if mode == "t" else 4):
        h1 = struct.unpack_from("<H", buf, off)[0]
        h2 = struct.unpack_from("<H", buf, off + 2)[0]
        if mode == "t":
            if (h1 >> 11) != 0x1E: continue          # 0xF000..0xF7FF
            if (h2 >> 14) != 3: continue             # 0xC000..0xFFFF
        else:
            w = struct.unpack_from("<I", buf, off)[0]
            if (w >> 25) != 0x7D: continue            # cond=0xE, 101x -> b/bl
        ins = list(cs.disasm(buf[off:off+4], base + off))
        if not ins: continue
        ins = ins[0]
        if ins.size != 4: continue
        t = target(ins)
        if t is not None and (t & ~1) in {w & ~1 for w in wants}:
            hits[[w for w in wants if (w & ~1) == (t & ~1)][0]].append((ins.address, ins.mnemonic))
    return hits

if __name__ == "__main__":
    path = sys.argv[1]
    wants = [int(x, 0) for x in sys.argv[2].split(",")]
    mode = "a" if "--arm" in sys.argv else "t"
    h = run(path, wants, mode)
    for w in wants:
        v = h[w]
        print("%#010x  命中 %d 处: %s" % (w, len(v), " ".join("%#x(%s)" % x for x in v[:14])))
