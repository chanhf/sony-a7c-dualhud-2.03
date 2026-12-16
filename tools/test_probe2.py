"""离线自测 probe2.py 的编码器与占位替换（不连相机）。

用法: python -B tools/test_probe2.py
"""
import importlib.util
import os
import struct
import sys
import types

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# 先把 ram_dualhud 换成桩，避免真正 import 时去连相机
stub = types.ModuleType("ram_dualhud")
stub.ROOT = ROOT
sys.modules["ram_dualhud"] = stub

spec = importlib.util.spec_from_file_location("probe2", os.path.join(ROOT, "ram", "probe2.py"))
p2 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(p2)


def main():
    fails = []

    # 1) b.w 编码器：与真机已验证过的编码比对（entry 0x06C69120 -> 0x0759A9D4 = 31 f1 58 9c）
    got = p2.b_w(0x06C69120, 0x0759A9D4).hex()
    ok = got == "31f1589c"
    print("1) b.w 编码 %s  期望 31f1589c  %s" % (got, "OK" if ok else "FAIL"))
    if not ok:
        fails.append("b_w")

    # 2) 占位替换：四个占位必须各出现一次且被替换干净
    base, scratch = 0x0630B000, 0x07780000
    code = p2.build_payload(base, scratch)
    print("2) payload %d B" % len(code))
    for name, mark in (("SCR", p2.SCR_MARK), ("T1", p2.T1_MARK),
                       ("T2", p2.T2_MARK), ("T3", p2.T3_MARK)):
        n = code.count(mark)
        print("   %s 残留 %d 处 %s" % (name, n, "OK" if n == 0 else "FAIL"))
        if n:
            fails.append(name)

    # 3) 填进去的值是否为目标地址
    checks = [
        ("SCR", scratch),
        ("T1", base + 0x854790 | 1),
        ("T2", base + 0x854946 | 1),
        ("T3", base + 0x85E27C | 1),
    ]
    for name, val in checks:
        n = code.count(struct.pack("<I", val))
        print("3) %s = %#010x 出现 %d 次 %s" % (name, val, n, "OK" if n == 1 else "FAIL"))
        if n != 1:
            fails.append(name)

    print("---- verdict ----")
    if fails:
        print("FAIL:", ", ".join(fails))
        return 1
    print("PASS: 编码器与占位替换全部正确")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
