"""把任一 DIAGx.mod（SMOD v2，带 RLC1 重定位）直接注入 RAM（不走 SD 卡 / 模块加载器）。

全部改动只在内存，断电即恢复。用于 SD 卡不在电脑上时。

  python tools\\ram_diag_install.py --mod build\\DIAG8.mod --magic 0x38474144

预检：
  * 洞穴 libObj+0x01191E00 必须全零，或已是上一版我们注入的模板（JMP4 开头）→ 允许覆盖
  * 每个钩点当前 8 字节 == 模块 original，或已经是我们上一版写的模板（dff800f0 开头）→ 允许覆盖
"""
from __future__ import annotations

import argparse
import hashlib
import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "ram"))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import ram_dualhud as R  # noqa: E402

CAVE_OFF = 0x01191E00
LOG_OFF = 0x1480000
JMP4 = bytes.fromhex("dff800f0")


def parse_mod(blob: bytes):
    magic, ver, flags, raw_name, code_size, fnv, bss, on, off, nhooks = \
        struct.unpack_from("<III32s6I", blob, 0)
    assert magic == 0x444F4D53 and ver == 2, hex(magic)
    hooks = []
    for i in range(nhooks):
        pos = 68 + i * 40
        target, patch, fixup, pad, orig, tmpl = struct.unpack_from("<IBB2s16s16s", blob, pos)
        hooks.append(dict(target=target, patch=patch, fixup=fixup,
                          original=orig[:patch], template=tmpl[:patch]))
    code_off = 68 + nhooks * 40
    code = bytearray(blob[code_off:code_off + code_size])
    v = 0x811C9DC5
    for b in code:
        v = ((v ^ b) * 0x01000193) & 0xFFFFFFFF
    assert v == fnv, "code FNV 不符"
    pos = code_off + code_size
    rmagic, nlib, nrel = struct.unpack_from("<IHH", blob, pos)
    assert rmagic == 0x31434C52, hex(rmagic)
    pos += 8
    libs = []
    for _ in range(nlib):
        lo, hi, raw = struct.unpack_from("<II24s", blob, pos)
        libs.append((lo, hi, raw.split(b"\0")[0].decode()))
        pos += 32
    rels = []
    for _ in range(nrel):
        w, = struct.unpack_from("<I", blob, pos)
        rels.append((w >> 24, w & 0xFFFFFF))
        pos += 4
    return dict(code=code, hooks=hooks, libs=libs, rels=rels)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mod", required=True)
    ap.add_argument("--magic", type=lambda s: int(s, 0), required=True)
    ap.add_argument("--check", action="store_true")
    a = ap.parse_args()

    blob = open(a.mod, "rb").read()
    mod = parse_mod(blob)
    pid = R.pid()
    lib = R.module_base(pid, "libObj.so")
    vu2 = R.module_base(pid, "viewUnified2.so")
    print("pid=%d libObj=%#010x viewUnified2=%#010x" % (pid, lib, vu2))
    print("%s sha256=%s code=%d hooks=%d" % (a.mod, hashlib.sha256(blob).hexdigest()[:16],
                                             len(mod["code"]), len(mod["hooks"])))

    name2base = {"libObj.so": lib, "viewUnified2.so": vu2}
    code = bytearray(mod["code"])
    for li, off in mod["rels"]:
        lo, hi, name = mod["libs"][li]
        delta = name2base[name] - lo
        val, = struct.unpack_from("<I", code, off)
        struct.pack_into("<I", code, off, (val + delta) & 0xFFFFFFFF)
    cave = lib + CAVE_OFF

    hooks = []
    for h in mod["hooks"]:
        t = h["target"]
        if 0x155E6000 <= t < 0x16385000:
            addr = vu2 + (t - 0x155E6000)
        elif 0x05D00000 <= t < 0x07190000:
            addr = lib + (t - 0x05D00000)
        else:
            raise SystemExit("钩点 %#x 不在已知库范围" % t)
        tmpl = bytearray(h["template"])
        ent = 0
        if h["fixup"] != 0xFF:
            ent, = struct.unpack_from("<I", tmpl, h["fixup"])
            struct.pack_into("<I", tmpl, h["fixup"], cave + ent)
        hooks.append(dict(addr=addr, patch=bytes(tmpl), original=h["original"], ent=ent))

    ok = True
    cur_cave = R.read_mem(pid, cave, len(code))
    ours_n = 0
    for hp in hooks:
        cur = R.read_mem(pid, hp["addr"], len(hp["patch"]))
        hp["cur"] = cur
        same = cur == hp["original"]
        ours = cur.startswith(JMP4) or cur.startswith(bytes.fromhex("dff804f0"))
        ours_n += 1 if ours else 0
        print("钩点 %#x 当前 %s %s" % (hp["addr"], cur.hex(),
                                       "原厂" if same else ("我方旧模板" if ours else "!! 未知")))
        ok = ok and (same or ours)
    if any(cur_cave):
        if ours_n >= 4:
            print("洞穴已有我方上一版注入（%d 个旧钩点，允许覆盖）" % ours_n)
        else:
            print("!! 洞穴不全是零（前 16B %s）" % cur_cave[:16].hex())
            ok = False
    if a.check:
        return 0 if ok else 2
    if not ok:
        raise SystemExit("预检不过，未写任何字节")

    # 0) 先把旧模板的钩点还原成原厂字节（代码布局变了的版本必须这么做，否则窗口期会跳错）
    unh = 0
    for hp in hooks:
        if hp["cur"].startswith(JMP4) and hp["cur"] != hp["original"]:
            R.write_mem(pid, hp["addr"], hp["original"])
            rb = R.read_mem(pid, hp["addr"], len(hp["patch"]))
            if rb != hp["original"]:
                raise SystemExit("还原钩点 %#x 失败" % hp["addr"])
            unh += 1
    if unh:
        print("[0] 已先还原 %d 个旧钩点为原厂字节" % unh)

    R.write_mem(pid, cave, bytes(code))
    back = R.read_mem(pid, cave, len(code))
    print("[1] 代码 %d B -> %#010x 回读%s" % (len(code), cave, "一致" if back == bytes(code) else "不一致!!"))
    if back != bytes(code):
        raise SystemExit("代码写回读不一致")

    # 日志头清零 + magic（逐个 4 字节写，避免与并发计数冲突的整块回读校验误报）
    R.write_mem(pid, lib + LOG_OFF, b"\0" * 0x40)
    R.write_mem(pid, lib + LOG_OFF + 0x30, struct.pack("<I", a.magic))
    hdr = R.read_mem(pid, lib + LOG_OFF, 0x40)
    good = struct.unpack_from("<I", hdr, 0x30)[0] == a.magic
    print("[2] 日志头 magic %s %s" % ("OK" if good else "失败!!", hdr[:8].hex()))
    if not good:
        raise SystemExit("日志头初始化失败")

    for i, hp in enumerate(hooks):
        R.write_mem(pid, hp["addr"], hp["patch"])
        r = R.read_mem(pid, hp["addr"], len(hp["patch"]))
        print("[3.%d] %#010x 写 %s 回读%s" % (i, hp["addr"], hp["patch"].hex(),
                                             "一致" if r == hp["patch"] else "不一致!!"))
        if r != hp["patch"]:
            raise SystemExit("钩点 %d 写回读不一致" % i)
    print("完成 magic=%#x" % a.magic)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())