"""通用 RAM 字节补丁：check / apply / restore，带原值校验与回读。

用法:
  python ram\patch_bytes.py vu2 0x1B5FFA 05d1 00bf check
  python ram\patch_bytes.py vu2 0x1B5FFA 05d1 00bf apply
  python ram\patch_bytes.py vu2 0x1B5FFA 05d1 00bf restore

check  只读：确认设备上当前字节等于 orig（或已是 new）
apply  写 new，回读校验，原值存盘 out\<mod>_<off>.orig
restore 写回 orig（必须已在盘上或由参数给出）
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ram_dualhud as R
import ground as G

MODS = {"vu2": "viewUnified2.so", "libobj": "libObj.so"}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("mod", choices=list(MODS))
    ap.add_argument("off")
    ap.add_argument("orig")
    ap.add_argument("new")
    ap.add_argument("cmd", choices=["check", "apply", "restore"])
    a = ap.parse_args()

    off = int(a.off, 16)
    orig = bytes.fromhex(a.orig)
    new = bytes.fromhex(a.new)
    if len(orig) != len(new):
        raise SystemExit("orig/new 长度不一致")

    p = R.pid()
    base = G.base_of(p, MODS[a.mod])
    if not base:
        raise SystemExit("模块基址读取失败")
    addr = base + off
    cur = R.read_mem(p, addr, len(orig))
    if len(cur) != len(orig):
        raise SystemExit("读取失败")
    print("pid=%d %s=%#x 地址 %#x" % (p, MODS[a.mod], base, addr))
    print("原 %s / 新 %s / 当前 %s" % (orig.hex(), new.hex(), cur.hex()))
    store = os.path.join(R.ROOT, "out", "patch_%s_%x.orig" % (a.mod, off))

    if a.cmd == "check":
        tag = "未改" if cur == orig else ("已打" if cur == new else "意外值")
        print("状态: %s" % tag)
        return

    if a.cmd == "restore":
        val = orig
        if os.path.exists(store):
            val = open(store, "rb").read()
            if len(val) != len(orig):
                raise SystemExit("存盘原值长度异常")
        if cur == val:
            print("已是原值，无需回滚")
            return
        R.write_verify(p, addr, val)
        print("已回滚为 %s" % val.hex())
        return

    if cur == new:
        raise SystemExit("已是新值，勿重复写入")
    if cur != orig:
        raise SystemExit("当前字节与原值不符(%s)，拒绝写入" % cur.hex())
    open(store, "wb").write(orig)
    R.write_verify(p, addr, new)
    print("已写入；原值存盘 %s" % store)


if __name__ == "__main__":
    main()
