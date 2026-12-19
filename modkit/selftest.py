#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""selftest.py —— modkit 回归自测（纯标准库 + 子进程）。

用当前解释器调 mt2mod 按 MenuTouch v156 预设重建一份模块，再用 check_mod 校验，
并和已知基线比对（长度 / sha256）。任何一步不符就返回 1。

用法:  python selftest.py
退出码: 0 通过；1 失败或基线不符；2 所需外部文件缺失（跳过，不算失败）
"""
from __future__ import annotations

import hashlib
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PY = sys.executable
BASE_SIZE = 2172
BASE_SHA = "0c13cfe5b12fe6c0f4ba9714d7b1f7dfe85e962b811c398a1c8efa0106e3eb2e"

INPUTS = {
    "payload": Path(r"C:\Users\ccchf\WorkBuddy\2026-12-14-00-37-53\_mt203\sony-a7c-menu-touch-2.03-main\payload\v156.bin"),
    "maps": Path(r"D:\fw203\touch_probe\maps288.txt"),
    "lib_root": Path(r"D:\fw203\level_histo\a7c-dualhud\fw"),
    "ref_from": Path(r"C:\Users\ccchf\WorkBuddy\2026-12-14-00-37-53\a7c-adapter\output\v0.5.0-fw203-sc001-validated\sd_card_files\mods\MenuTouchFull.mod"),
}


def main() -> int:
    missing = [str(p) for p in INPUTS.values() if not p.exists()]
    if missing:
        print("[skip] 外部输入不在本机（换机器属正常）：")
        for m in missing:
            print("  -", m)
        return 2
    out = HERE / "_out" / "selftest_MenuTouchFull.mod"
    out.parent.mkdir(exist_ok=True)
    cmd = [
        PY, str(HERE / "mt2mod.py"),
        "--payload", str(INPUTS["payload"]),
        "--maps", str(INPUTS["maps"]),
        "--lib-root", str(INPUTS["lib_root"]),
        "--ref-from", str(INPUTS["ref_from"]),
        "--hook", "0x69D53D0:12:0x00",
        "--hook", "0x69D551C:16:0x60",
        "--on", "0x40", "--on-stub",
        "--name", "Menu Touch Full",
        "--replay", "0x2A:24", "--replay-jump", "0x69D53DC",
        "--replay-head", "2de9f04715461422984684b0",
        "--no-book",
        "--out", str(out),
    ]
    r = subprocess.run(cmd, capture_output=True, text=True, errors="replace")
    tail = "\n".join(r.stdout.splitlines()[-8:])
    print("mt2mod rc =", r.returncode)
    print(tail)
    if r.returncode != 0:
        print("[FAIL] mt2mod 拒绝出包（严格模式未通过）")
        return 1
    c = subprocess.run([PY, str(HERE / "check_mod.py"), str(out)],
                       capture_output=True, text=True, errors="replace")
    print("check_mod rc =", c.returncode)
    if c.returncode != 0:
        print(c.stdout)
        print("[FAIL] check_mod 判不合格")
        return 1
    data = out.read_bytes()
    sha = hashlib.sha256(data).hexdigest()
    print(f"size={len(data)}  sha256={sha}")
    if len(data) != BASE_SIZE or sha != BASE_SHA:
        print(f"[WARN] 与基线不同（基线 {BASE_SIZE} B / {BASE_SHA}）。")
        print("       若你是故意修工具（比如改了模板/对齐），更新本文件的 BASE_SIZE/BASE_SHA 并在 KNOWN_BUGS.md 记录原因；")
        print("       否则视为回归 —— 回退你的改动。")
        return 1
    print("[PASS] 与基线一致")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())