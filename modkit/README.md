# modkit —— A7C 模块（SMOD v2）制作工具包

> 2026-12-18 提取。目的：下次要做新模块，直接从这里起步，不用再翻旧会话。
> 详细原理/参数/坑见 **[MT2MOD.md](MT2MOD.md)**；本页只讲「怎么最快跑起来」。

## 里面有什么

| 文件 | 作用 |
|---|---|
| `mt2mod.py` | **主力转换器**：RAM 注入式 payload `.bin` → 开机自愈的 `.mod`（自动处理 movw/movt、数据指针、重定位表）。最新版，42436 B，sha256 `54855279…C994` |
| `check_mod.py` | 独立校验/摘要器：不装 adapter 也能验结构、FNV、hook、重定位，打印 sha256。**每次出包必跑** |
| `MT2MOD.md` | 完整手册：三种地址载体、严格模式九项自检、on 返回值验收规则、四条对齐铁律、部署与回滚 |
| `AGENTS.md` | **给 AI 的自修/自建说明**：不变量、路线选择、症状→根因→动作决策树、收尾自检流程 |
| `spec.json` | 机器可读的 SMOD v2 容器规格 + 常量 + bug 台账 |
| `selftest.py` | 回归自测：重建 MenuTouch 基线并校验（工具改动后必跑） |
| `example_menu_touch.cmd` | 现成可跑的 MenuTouch v156 转换命令（当前基线 2172 B / `0c13cfe5…`，1 条 max-gap 提示） |
| `used_addrs.json` | **地址台账**：各模块占用的 hook 区间（库名+库内偏移）。出包自动记录，下次转换自动查重，冲突拒绝；`--book-list` 查看，`--book-import X.mod` 收录旧包，`--no-book` 跳过 |

Python 环境（capstone 5.0.7 已装）：

```powershell
$py = "C:\Users\ccchf\WorkBuddy\2026-12-14-00-37-53\a7c-adapter\.venv\Scripts\python.exe"
```

## 三条命令记住全部流程

```powershell
# 1) 只看分析，不落盘（先看 A 类/B 类归类对不对）
& $py D:\fw203\modkit\mt2mod.py --payload X.bin --maps maps.txt --lib-root <固件解包> `
     --ref-from <已知能跑的.mod> --hook 0x<运行时地址>:<patch字节>:<入口偏移> --on 0x40 --dry

# 2) 出包 + 报告
& $py D:\fw203\modkit\mt2mod.py ...同上... --on-stub --name "模块名" --flags 0xC `
     --out build\Xxx.mod --report build\Xxx.report.md

# 3) 验包（结构/FNV/hook/重定位/sha256）
& $py D:\fw203\modkit\check_mod.py build\Xxx.mod
```

## 上手前必须核对的 6 件事

1. **maps 与 payload 同一次会话** —— 不同会话工具自检也全自洽，装上去就是砖。
2. **`--ref-from` 优先**：拿同固件已能跑的官方/自建 `.mod` 继承 `ref_lo/ref_hi/flags/跳板形状`，比拿 maps 基址当 `ref_lo` 稳。
3. **`--on-stub` 必加**（除非你确定 on 自己返回非零）：core 判据是 `on() 返回值 & 3 != 0`，裸 `bx lr` 会被立刻 `mod_off`，表现是「Mods 里点不开」。
4. **默认开启**用 `--flags 0xC`（`RELOC|AUTO_ON`，参照 `core.c` 的 `SMOD_V2_FLAG_AUTO_ON=8`）。
5. **名字中文没问题**，但要 UTF-8 且含 NUL ≤ 32 B；`水平仪同显` 这类 5 字名安全。
6. **4 字节对齐**：code 长度、池偏移、载荷起始必须 4 对齐；记录指针指向缓冲**基址**（含 4 B tag），不是 `+4`（M-39）。

## 出包后

```
SD 卡 mods\ ← 拷 .mod → 安全弹出 → 装电池冷启 → MENU → Mods 里应出现模块名
回滚：删掉 mods\ 里该文件，拔电池冷启（RAM 里的钩子/载荷全随断电消失）
```

RAM 注入快速验证（不写卡）：`tools\ram_diag_install.py --mod build\Xxx.mod --magic 0x........`，用完 `ram_diag_uninstall.py`。

## 两条路，别混

- **A. 已有 RAM payload → 转成模块**：`mt2mod.py`（菜单触控 v156 就是这条路，2160 B）。
- **B. 从零写 code（自造指令 + 记录载荷）**：参考 `D:\fw203\level_histo\a7c-dualhud\tools\build_dualhud203_mod.py`（直方图+水平仪同显，4004 B，`efd7ad82…`），它就是按本手册的容器规则手写的构建器。