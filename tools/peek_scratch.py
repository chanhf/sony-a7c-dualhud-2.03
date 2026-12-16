"""只读：抓模块运行态的代码镜像 / 载荷 / 便签，与 DualHud.mod 比对。不写内存。

用法：python tools\\peek_scratch.py
"""
import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "ram"))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import ram_dualhud as R  # noqa: E402

MOD = os.path.join(ROOT, "build", "DualHud.mod")


def main():
    p = R.pid()
    ms = R.maps(p)
    print("pid = %d，映射 %d 段" % (p, len(ms)))

    mod = open(MOD, "rb").read()
    nhook = struct.unpack_from("<I", mod, 0x40)[0]
    code_off = 0x44 + 40 * nhook
    code_size = struct.unpack_from("<I", mod, 0x2C)[0]
    code = mod[code_off:code_off + code_size]
    sig = code[0x200:0x210]

    base = None
    for m in []:
        pass
    # 直接从 H0 跳板的字面量槽取 entry，再 &~1 得代码基址（最省 USB 往返）
    lib = R.module_base(p, "libObj.so")
    w = R.read_mem(p, lib + 0x5E979A + 4, 4)
    if len(w) == 4:
        entry = struct.unpack("<I", w)[0]
        base = entry & ~1
        print("H0 跳板 entry=0x%08X -> 代码基址 0x%08X" % (entry, base))

    if base is not None:
        mem = R.read_mem(p, base, code_size)
        print("代码镜像 %d B：%s" % (len(mem), "与 .mod 完全一致" if mem == code else "不一致"))
        if mem != code:
            for i in range(0, min(len(mem), code_size), 4):
                if mem[i:i + 4] != code[i:i + 4]:
                    print("  首个差异 +0x%03X 内存 %s / mod %s"
                          % (i, mem[i:i + 4].hex(), code[i:i + 4].hex()))
                    break

    lib = R.module_base(p, "libObj.so")
    scratch = lib + 0x1468C00
    payload_base = lib + 0x1468000
    sc = R.read_mem(p, scratch, 64)
    print("\nlibObj = 0x%08X  便签 = 0x%08X" % (lib, scratch))
    print("便签 64 B: " + sc.hex())
    if len(sc) >= 0x20:
        f = struct.unpack_from("<8I", sc, 0)
        print("  +00 magic  0x%08X %r" % (f[0], sc[0:4]))
        print("  +04 钩子    %d" % f[1])
        print("  +08 换指针  %d" % f[2])
        print("  +0C 载荷长  %d" % f[3])
        print("  +10 flags   0x%X" % f[4])
        print("  +18 mode    %d" % struct.unpack_from("<I", sc, 0x18)[0])
    print("载荷首 32 B: " + R.read_mem(p, payload_base, 32).hex())

    vu2 = R.module_base(p, "viewUnified2.so")
    print("\nH0 libObj+0x5E979A: " + R.read_mem(p, lib + 0x5E979A, 16).hex())
    print("H1 vu2+0x1B5FC8:    " + R.read_mem(p, vu2 + 0x1B5FC8, 16).hex())


if __name__ == "__main__":
    main()