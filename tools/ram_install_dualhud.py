"""把 DualHud203.mod（SMOD v2, RLC1 重定位）直接注入 RAM 验证（不走 SD 卡 / 模块加载器，断电即恢复）。

  python tools\\ram_install_dualhud.py --mod build\\DualHud203.mod --check
  python tools\\ram_install_dualhud.py --mod build\\DualHud203.mod

做的事 = 加载器 + on() 的等效：
  1. RLC1 重定位 code（libObj/viewUnified2 差值）；
  2. 把载荷（code+0x3C0 起 2896B）写到 libObj+0x1468000 并回读；
  3. 写便签 libObj+0x1468C00 = [magic 'DH2'][armed=1][0][0][0][0] 并回读；
  4. 把 code 写到洞穴 libObj+0x01191E00（先检零）并回读；
  5. 逐个钩点写模板（entry = 洞穴 + 模块里的入口偏移）并回读。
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
from ram_diag_install import parse_mod  # noqa: E402

CAVE_OFF = 0x01191E00
PAYLOAD_DST = 0x1468000
PAYLOAD_OFF = 0x3C0
SCRATCH = 0x1468C00
MAGIC = 0x32444844
JMP4 = bytes.fromhex("dff800f0")
JMP4B = bytes.fromhex("dff804f0")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mod", default=os.path.join(ROOT, "build", "DualHud203.mod"))
    ap.add_argument("--payload-off", type=lambda s: int(s, 0), default=PAYLOAD_OFF,
                    help="载荷在 code 内的偏移（默认 0x3C0；探针/新布局包按构建输出传）")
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
    payload = bytes(code[a.payload_off:])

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
    cur_sc = R.read_mem(pid, lib + SCRATCH, 0x18)
    sc_magic = struct.unpack_from("<I", cur_sc, 0)[0] if len(cur_sc) >= 4 else 0
    sc_ok = (not any(cur_sc)) or sc_magic == MAGIC
    ours_n = 0
    for hp in hooks:
        cur = R.read_mem(pid, hp["addr"], len(hp["patch"]))
        hp["cur"] = cur
        same = cur == hp["original"]
        ours = cur.startswith(JMP4) or cur.startswith(JMP4B)
        ours_n += 1 if ours else 0
        print("钩点 %#x 当前 %s %s" % (hp["addr"], cur.hex(),
                                       "原厂" if same else ("我方旧模板" if ours else "!! 未知")))
        ok = ok and (same or ours)
    cav_ok = (len(cur_cave) == len(code) and not any(cur_cave)) or cur_cave == bytes(code) \
        or (cur_cave.startswith(JMP4)) or (sc_ok and ours_n == len(hooks))
    print("洞穴 %#010x len=%d %s" % (cave, len(code), "空/我方旧版 OK" if cav_ok else "!! 非空"))
    ok = ok and cav_ok
    print("便签 %#010x 当前 %s %s" % (lib + SCRATCH, cur_sc.hex(), "空/我方 OK" if sc_ok else "!! 未知"))
    ok = ok and sc_ok
    if a.check:
        print("预检", "OK" if ok else "不通过")
        return 0 if ok else 2
    if not ok:
        raise SystemExit("预检不过，未写任何字节")

    # 0) 旧模板先还原成原厂字节（代码布局变了，避免窗口期跳到旧洞穴）
    for hp in hooks:
        if (hp["cur"].startswith(JMP4) or hp["cur"].startswith(JMP4B)) and hp["cur"] != hp["original"]:
            R.write_mem(pid, hp["addr"], hp["original"])
            rb = R.read_mem(pid, hp["addr"], len(hp["original"]))
            if rb != hp["original"]:
                raise SystemExit("还原钩点 %#x 失败" % hp["addr"])
            print("[0] 已还原钩点 %#x 为原厂" % hp["addr"])

    # 1) 载荷
    R.write_mem(pid, lib + PAYLOAD_DST, payload)
    rb = R.read_mem(pid, lib + PAYLOAD_DST, len(payload))
    print("[1] 载荷 %d B -> %#010x 回读%s" % (len(payload), lib + PAYLOAD_DST, "一致" if rb == payload else "不一致!!"))
    if rb != payload:
        raise SystemExit("载荷回读不一致")

    # 2) 洞穴 code
    R.write_mem(pid, cave, bytes(code))
    rb = R.read_mem(pid, cave, len(code))
    print("[2] 代码 %d B -> %#010x 回读%s" % (len(code), cave, "一致" if rb == bytes(code) else "不一致!!"))
    if rb != bytes(code):
        raise SystemExit("代码回读不一致")

    # 3) 便签（armed=1）
    sc = struct.pack("<6I", MAGIC, 1, 0, 0, 0, 0)
    R.write_mem(pid, lib + SCRATCH, sc)
    rb = R.read_mem(pid, lib + SCRATCH, 0x18)
    print("[3] 便签 -> %s 回读 %s %s" % (lib + SCRATCH, rb.hex() if rb else "NONE", "一致" if rb == sc else "!!不一致"))
    if rb != sc:
        raise SystemExit("便签回读不一致")

    # 4) 钩点
    for i, hp in enumerate(hooks):
        R.write_mem(pid, hp["addr"], hp["patch"])
        r = R.read_mem(pid, hp["addr"], len(hp["patch"]))
        print("[4.%d] %#010x 写 %s 回读%s" % (i, hp["addr"], hp["patch"].hex(),
                                             "一致" if r == hp["patch"] else "不一致!!"))
        if r != hp["patch"]:
            raise SystemExit("钩点 %d 写回读不一致" % i)
    print("完成：RAM 注入 %s" % os.path.basename(a.mod))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())