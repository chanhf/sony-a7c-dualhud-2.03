"""构建 RAM 注入用的二进制（不需要 ARM 工具链，也不碰相机）。

做的事：
  1. 用 keystone 汇编 src/*.S；
  2. 跑 tools/asm_check.py 的同一套检查（自跳 / 分支落点 / NEON / 解码 / 尺寸）；
  3. 按给定的 libObj 运行期基址替换占位常量（不给就看 bin 里的 0xDEADBEEF 原样留着，
     由 ram_dualhud.py 在注入前填）；
  4. 写 out/build_manifest.json：md5、长度、待填偏移、预计写入地址。

用法：
  python ram/build.py
  python ram/build.py --libobj-base 0x63BCD00
"""
import argparse
import hashlib
import json
import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))

from asm_check import CAVE_BASE, CAVE_LEN, assemble, check  # noqa: E402

RESUME_VADDR = 0x00861124
PLACEHOLDER = 0xDEADBEEF
TARGETS = [
    {"name": "probe_getresid", "src": "src/probe_getresid.S", "out": "out/probe_getresid.bin"},
]


def build_one(t, libobj_base):
    src = os.path.join(ROOT, t["src"])
    code = bytearray(assemble(src, CAVE_BASE))
    insns, problems = check(bytes(code), CAVE_BASE)

    mark = code.find(struct.pack("<I", PLACEHOLDER))
    if mark < 0:
        raise SystemExit("%s: 找不到 0xDEADBEEF 占位" % t["name"])
    if libobj_base is not None:
        struct.pack_into("<I", code, mark, (libobj_base + RESUME_VADDR) | 1)

    dst = os.path.join(ROOT, t["out"])
    open(dst, "wb").write(bytes(code))

    entry = {
        "name": t["name"],
        "src": t["src"],
        "bin": t["out"],
        "size": len(code),
        "md5": hashlib.md5(bytes(code)).hexdigest(),
        "cave_free": CAVE_LEN - len(code),
        "placeholder_off": hex(mark),
        "resume_value": hex((libobj_base + RESUME_VADDR | 1)) if libobj_base is not None else "填 (libObj_base+0x861124)|1",
        "verdict": "PASS" if not problems else "FAIL",
        "problems": problems,
        "insns": len(insns),
    }
    print("%-16s %4d B  md5 %s  %s" % (t["name"], len(code), entry["md5"], entry["verdict"]))
    for p in problems:
        print("   FAIL:", p)
    return entry


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--libobj-base", type=lambda s: int(s, 0), default=None)
    args = ap.parse_args()

    entries = [build_one(t, args.libobj_base) for t in TARGETS]
    bad = [e for e in entries if e["verdict"] != "PASS"]
    man = {
        "cave_base": hex(CAVE_BASE),
        "cave_len": CAVE_LEN,
        "libobj_base": hex(args.libobj_base) if args.libobj_base else None,
        "items": entries,
    }
    path = os.path.join(ROOT, "out", "build_manifest.json")
    json.dump(man, open(path, "w"), indent=1)
    print("清单:", path)
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
