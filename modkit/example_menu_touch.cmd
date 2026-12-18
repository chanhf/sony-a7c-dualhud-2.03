@echo off
REM ============================================================
REM  MenuTouch v156 -> SMOD 模块（现成预设，可当回归测试）
REM  当前工具版本基线：2172 B  sha256 0c13cfe5...e3eb2e
REM  预期自检：9 项全 OK，仅 1 条 max-gap「注意」（不阻止）
REM  用法：把本文件放在 modkit 目录，双击；或改下面 PY 路径
REM ============================================================
set PY=C:\Users\ccchf\WorkBuddy\2026-12-14-00-37-53\a7c-adapter\.venv\Scripts\python.exe
set HERE=%~dp0

"%PY%" "%HERE%mt2mod.py" ^
  --payload "C:\Users\ccchf\WorkBuddy\2026-12-14-00-37-53\_mt203\sony-a7c-menu-touch-2.03-main\payload\v156.bin" ^
  --maps "D:\fw203\touch_probe\maps288.txt" ^
  --lib-root "D:\fw203\level_histo\a7c-dualhud\fw" ^
  --ref-from "C:\Users\ccchf\WorkBuddy\2026-12-14-00-37-53\a7c-adapter\output\v0.5.0-fw203-sc001-validated\sd_card_files\mods\MenuTouchFull.mod" ^
  --hook 0x69D53D0:12:0x00 ^
  --hook 0x69D551C:16:0x60 ^
  --on 0x40 --on-stub ^
  --name "Menu Touch Full" ^
  --replay 0x2A:24 --replay-jump 0x69D53DC --replay-head 2de9f04715461422984684b0 ^
  --out "%HERE%_out\MenuTouchFull.mod" ^
  --report "%HERE%_out\MenuTouchFull.report.md"

echo.
echo ---- check ----
"%PY%" "%HERE%check_mod.py" "%HERE%_out\MenuTouchFull.mod"
pause