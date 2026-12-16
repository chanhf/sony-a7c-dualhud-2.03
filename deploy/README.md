# 部署与开关

## 相机上的文件

```
/mnt/dual_hud/
├─ dual_hud_a7c.so         编译产物（build/out/）
├─ dual_hud_slot29.bin     补丁记录（out/，2859 B 含 12 B 头）
└─ dual_hud.enable         空文件即启用
```

注入沿用现成的 autoexec / 预加载链（与 LOOK 浮层同一条），预加载该 .so 即可，
构造函数自会找 `libObj.so`、改 GOT 槽、读 payload。

## 环境变量（调试用）

| 变量 | 作用 |
|---|---|
| `DUALHUD_DRY_RUN=1` | 只定位记录、打印 `ptr_off/len_off`，不写内存 |
| `DUALHUD_PROBE=1` | 命中资源 id 时 dump `this` 起 0x60 字节 |
| `DUALHUD_BIN=/tmp/x.bin` | 换 payload 路径 |

## 上线顺序

1. 只放 `.so` + `.enable`，带 `DUALHUD_DRY_RUN=1` 起，看 stderr 日志里
   `record: ptr_off=… len_off=…` 是否出现；没出现说明记录对象不是从 `this` 直接指向，
   把 `DUALHUD_PROBE=1` 的 dump 贴回来，按实际字段改 `find_fields()` 的扫描范围。
2. 字段确认后去掉 dry-run，切到「水平」档看直方图是否出现。
3. 不出现 → 换 `out/dual_hud_slot2a.bin`，或按 docs/03 的 P1 路线重烘。

## 回滚

删掉 `.enable` 并重启即可；运行中卸载也可行（GOT 槽已保存原值），但不建议在
拍摄界面热卸载——记录指针可能正被读。
