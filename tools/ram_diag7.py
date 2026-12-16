"""把 DIAG7.mod 的 4 个只读日志钩子直接注入 RAM（不走 SD 卡 / 模块加载器）。

SD 卡不在电脑上（无 E: 盘）时用这个：全部改动只在内存，断电即恢复。

做的事：
  1. 读 build\\DIAG7.mod，按 RLC1 把 code 里的 6 个池字改成本机运行时基址；
  2. 把 code（0x320 B）写到 libObj r-xp 的零区洞穴 libObj+0x01191E00（全零校验通过才写）；
  3. 初始化日志区 libObj+0x1480000（清零 +0x00..0x2F，写 magic 'DAG7'）；
  4. 在 4 个钩点写 8 字节模板（ldr.w pc,[pc,#0] + 字面量 = 洞穴里 handler 地址），
     写前核对原厂字节 == 模块里 original 字段。

用法：
  python tools\\ram_diag7.py            # 全流程（幂等：已注入则先报现状）
  python tools\\ram_diag7.py --check    # 只读检查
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

MOD_PATH = os.path.join(ROOT, "build", "DIAG7.mod")
CAVE_OFF = 0x01191E00
LOG_OFF = 0x1480000
MAGIC = 0x37474144  # 'DAG7'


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
    assert len(code) == code_size
    # FNV 自检
    v = 0x811C9DC5
    for b in code:
        v = ((v ^ b) * 0x01000193) & 0xFFFFFFFF
    assert v == fnv, "code FNV 不符 %#x != %#x" % (v, fnv)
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
    return dict(code=code, hooks=hooks, libs=libs, rels=rels, on=on)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    a = ap.parse_args()

    mod = parse_mod(open(MOD_PATH, "rb").read())
    pid = R.pid()
    lib = R.module_base(pid, "libObj.so")
    vu2 = R.module_base(pid, "viewUnified2.so")
    if not lib or not vu2:
        raise SystemExit("基址拿不到 libObj=%r vu2=%r" % (lib, vu2))
    print("pid=%d libObj=%#010x viewUnified2=%#010x" % (pid, lib, vu2))
    print("DIAG7.mod sha256=%s code=%d B hooks=%d"
          % (hashlib.sha256(open(MOD_PATH, "rb").read()).hexdigest()[:16],
             len(mod["code"]), len(mod["hooks"])))

    name2base = {"libObj.so": lib, "viewUnified2.so": vu2}
    code = bytearray(mod["code"])
    for li, off in mod["rels"]:
        lo, hi, name = mod["libs"][li]
        delta = name2base[name] - lo
        val, = struct.unpack_from("<I", code, off)
        struct.pack_into("<I", code, off, (val + delta) & 0xFFFFFFFF)
    cave = lib + CAVE_OFF

    hook_plan = []
    for h in mod["hooks"]:
        t = h["target"]
        if 0x155E6000 <= t < 0x16385000:
            addr = vu2 + (t - 0x155E6000)
        elif 0x05D00000 <= t < 0x07190000:
            addr = lib + (t - 0x05D00000)
        else:
            raise SystemExit("钩点 %#x 不在已知库范围" % t)
        tmpl = bytearray(h["template"])
        if h["fixup"] != 0xFF:
            off = h["fixup"]
            ent, = struct.unpack_from("<I", tmpl, off)
            assert ent & 1 and ent < len(code), "entry 不合法 %#x" % ent
            struct.pack_into("<I", tmpl, off, cave + ent)
        hook_plan.append(dict(addr=addr, patch=bytes(tmpl), original=h["original"], ent=ent))

    # ---- 只读预检 ----
    ok = True
    cur_cave = R.read_mem(pid, cave, len(code))
    if any(cur_cave):
        print("!! 洞穴 %#x 不全是零（前 16B %s），拒绝写入" % (cave, cur_cave[:16].hex()))
        ok = False
    for hp in hook_plan:
        cur = R.read_mem(pid, hp["addr"], len(hp["patch"]))
        good = cur == hp["original"]
        print("钩点 %#x 当前 %s 原厂 %s %s" % (hp["addr"], cur.hex(), hp["original"].hex(),
                                          "OK" if good else "!! 不符"))
        hp["cur"] = cur
        ok = ok and good
    hdr = R.read_mem(pid, lib + LOG_OFF, 0x40)
    print("日志区头 %s" % hdr[:16].hex(" "))
    if a.check:
        return 0 if ok else 2
    if not ok:
        raise SystemExit("预检不过，未写任何字节")

    # ---- 1) 代码 ----
    R.write_mem(pid, cave, bytes(code))
    back = R.read_mem(pid, cave, len(code))
    print("[1] 代码 %d B -> %#010x 回读%s" % (len(code), cave, "一致" if back == bytes(code) else "不一致!!"))
    if back != bytes(code):
        raise SystemExit("代码写回读不一致")

    # ---- 2) 日志区初始化 ----
    R.write_mem(pid, lib + LOG_OFF, b"\0" * 0x40)
    R.write_mem(pid, lib + LOG_OFF + 0x30, struct.pack("<I", MAGIC))
    hdr2 = R.read_mem(pid, lib + LOG_OFF, 0x40)
    good = struct.unpack_from("<I", hdr2, 0x30)[0] == MAGIC and not any(hdr2[:0x30])
    print("[2] 日志头清零+magic: %s (%s)" % (hdr2[:8].hex(), "OK" if good else "失败!!"))
    if not good:
        raise SystemExit("日志头初始化失败")
    # 清一下 ring（256*16），旧脏数据不要混进来
    R.write_mem(pid, lib + LOG_OFF + 0x40, b"\0" * 0x1000)

    # ---- 3) 钩点 ----
    for i, hp in enumerate(hook_plan):
        R.write_mem(pid, hp["addr"], hp["patch"])
        r = R.read_mem(pid, hp["addr"], len(hp["patch"]))
        print("[3.%d] %#010x 写 %s 回读%s (ent=code+%#x)"
              % (i, hp["addr"], hp["patch"].hex(), "一致" if r == hp["patch"] else "不一致!!", hp["ent"] - 1))
        if r != hp["patch"]:
            raise SystemExit("钩点 %d 写回读不一致" % i)

    hdr3 = R.read_mem(pid, lib + LOG_OFF, 0x40)
    print("\n完成：magic=%#x 日志区=%#010x" % (struct.unpack_from("<I", hdr3, 0x30)[0], lib + LOG_OFF))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())