# mt2mod —— RAM 注入 payload → SMOD 模块 完整手册

适用：ILCE-7C（A7C）FW 2.03 / SMOD v2。工具版本 2026-12-14 20:31（42436 B，sha256 `54855279DA5525F663C95BCBFCC1963AA39C27C9F552947EB2F1ECDE2F60C994`）。

同目录另有：
- `check_mod.py` —— 独立校验器（纯标准库，不依赖 adapter），每次出包都跑一遍
- `README.md` —— 一页速查
- 参考实现（从零构建的案例）：`D:\fw203\level_histo\a7c-dualhud\tools\build_dualhud203_mod.py`

---

## 1. 它解决什么

触控类项目原本把 payload 直接注进 LIB 洞穴（`b.w` 盖函数入口）。两个硬伤：

| 问题 | 后果 |
|---|---|
| payload 里是**绝对地址**（构建那次会话的运行时地址） | 换次开机整体错位 |
| 靠 RAM 注入 | 断电磁即失效，每次开机重来 |

SMOD 模块两者都能解。`core` 加载时会按 **RLC1** 把登记的 4 字节重算成：

```
运行时地址 = 本次该库实际基址 + (表内登记值 − 该库 ref_lo)
```

所以把旧会话地址换成**链接地址**（`ref_lo + 库内偏移`）并登记，模块就永久、开机自愈。
难点全在「哪些字节是地址」。

---

## 2. 三种地址载体

| 类型 | 形态 | 处理 | 风险 |
|---|---|---|---|
| **A. MOVW_MOVT** | `movw rX,#lo` + `movt rX,#hi` | 原位换成 8 B `ldr.w rX,[pc,#imm]` + `nop;nop`，真值进 code 末尾 literal 池 | 中（改指令，长度不变） |
| **B. DATA_PTR** | code 里成型的 4 B 指针（数据区/vtable/跳转表） | **就地改值** + 登记，一条指令不动 | 低 |
| **C. ADR_REL** | `adr rX,#imm` | PC 相对，本身不需重定位；只用来定位 B 类数据区 | 无 |

- A 类换成 `ldr.w` 是因为 RLC1 只能重定位「4 B 连续值」，改不了两条指令各自的 imm16；`8 B → 8 B` 长度不变，内部跳转全部不受影响。`ldr.w` 的 imm 只有 12 位（≤ +4095），池够不到时工具**直接报错**，不会硬塞。
- **B 类最容易漏**：v156 的数据区 `0x6C8~0x708` 有 12 个指针被 `adr` 引用，漏登记 → 加载后全是野指针，一进菜单就报错。capstone 会把数据区强行解码成指令，所以不能靠「是否落在指令区间」判断，工具改用**连续块扩展**（相邻 4 B 也是库地址就继续扩）。边界不清时用 `--data lo:len` 钉死。
- 落在库 rw 段之后的**匿名映射（.bss 扩展）**里的指针，`owner_of()` 认不出，用 `--extra-reloc 偏移:库名:库内偏移` 强制登记。

---

## 3. 需要准备什么

| 输入 | 从哪来 | 说明 |
|---|---|---|
| payload `.bin` | 原项目 `payload/` 下 | 就是原来注入的那份字节 |
| maps 快照 | payload 构建**那次会话**的 `/proc/<pid>/maps` | 不同会话 → 全盘错位且**工具察觉不到** |
| 固件解包目录 | 含 `libObj.so` / `viewUnified2.so` | 只取 hook 处被覆盖的原厂字节 |
| 一份能跑的 `.mod` | 官方原件最好 | 继承 `ref_lo/ref_hi/flags/fixup/跳板形状` |

拿 maps：`cat /proc/$(pidof im.elf)/maps > /tmp/x/maps.txt`，再把 payload 里每个地址往这份表里套，能对上才是同会话。现成例子：`D:\fw203\touch_probe\maps288.txt`。

---

## 4. 现成案例（可当回归测试）

### A. MenuTouch v156（payload 转换路线）

```powershell
& $py mt2mod.py `
  --payload "C:\Users\ccchf\WorkBuddy\2026-12-14-00-37-53\_mt203\sony-a7c-menu-touch-2.03-main\payload\v156.bin" `
  --maps "D:\fw203\touch_probe\maps288.txt" `
  --lib-root "D:\fw203\level_histo\a7c-dualhud\fw" `
  --ref-from "C:\Users\ccchf\WorkBuddy\2026-12-14-00-37-53\a7c-adapter\output\v0.5.0-fw203-sc001-validated\sd_card_files\mods\MenuTouchFull.mod" `
  --hook 0x69D53D0:12:0x00 --hook 0x69D551C:16:0x60 `
  --on 0x40 --on-stub --name "Menu Touch Full" `
  --replay 0x2A:24 --replay-jump 0x69D53DC --replay-head 2de9f04715461422984684b0 `
  --out "build\MenuTouchFull.mod" --report "build\MenuTouchFull.report.md"
```

当前工具版本的实测基线（2026-12-18 复跑）：

| 命令 | 产物 | sha256 | 自检 |
|---|---|---|---|
| 带 `--on-stub` | **2172 B** | `0c13cfe5b12fe6c0f4ba9714d7b1f7dfe85e962b811c398a1c8efa0106e3eb2e` | 通过，1 条「注意」（0x0194 movw/movt 恰在 max-gap 边界外，可加大 `--max-gap` 复核） |
| 去掉 `--on-stub` | 2164 B | `5376564f…` | **被严格模式拒绝**：on 入口是裸 `bx lr` → 这就是 core 会 `mod_off` 的那种包 |

> 旧文档里写的 2160 B / `fe5125c4…` 是更早版本工具的产物；工具修过对齐后长度会差几字节。**以「归类段 + 9 项自检全 OK」为准，不要拿哈希当验收线**（哈希只用于确认 SD 卡上跑的和本地出的是同一份）。

### B. DualHud203（从零构建路线，不走本工具）

直方图+水平仪同屏那个模块是手写 code（4 个 hook + 2896 B 记录载荷）用 `build_dualhud203_mod.py` 拼的，产物 4004 B / `efd7ad82…`。它体现的是同一套容器规则（header 68 B、hook 记录 40 B、RLC1），要新写「自造指令型」模块时以它为模板，不要硬套 mt2mod（mt2mod 面向「已有 payload」）。

---

## 5. 参数全表（与 `--help` 一致）

| 参数 | 说明 |
|---|---|
| `--payload` | 必填，原始 payload `.bin` |
| `--maps` | 必填，同会话 maps 快照 |
| `--hook 地址:字节数:入口偏移` | 可重复；顺序即 hook 序号。地址是**运行时地址**，字节数=原函数前几条指令长度 |
| `--on` / `--off` | on()/off() 的 code 偏移，`off` 默认同 `on` |
| `--on-stub` | **推荐**：code 末尾（池之后）追加 `movs r0,#3;bx lr` 与 `movs r0,#0;bx lr` 两个桩并指过去，+8 B |
| `--stub-at OFF` | 改成就地写桩（payload 有空闲字节时） |
| `--name` | Mods 列表显示名，UTF-8 含 NUL ≤ 32 B |
| `--ref-from` | 从可用 `.mod` 继承 `ref_lo/ref_hi/flags/fixup/跳板形状`（强烈推荐） |
| `--flags` | 覆盖 flags；**默认开启用 `0xC`**（`RELOC|AUTO_ON`） |
| `--fixup` / `--jump-template` | 覆盖继承的跳板参数（换固件才需要） |
| `--extra-reloc OFF:LIB:DELTA` | 强制把 `code+OFF` 的 4 B 按库内偏移 `DELTA` 重定位（.bss 匿名段指针） |
| `--orig-from` | 从 `.mod` 按相同 target 抄原厂字节 |
| `--lib-root` | 固件解包目录，按库名取原厂字节 |
| `--data lo:len` / `lo:hi` | 显式数据区，可重复。**数据区按不透明数据对待**：分段反汇编（`disasm_map`）逐行标记 `--data` 归属、严格模式递归下降/线性补扫/边界/覆盖检查都跳过它，里面即便像 movw/movt/ldr 的字面量也不会被误当指令或误登记（clang `-fPIC` 常量池/跳转表场景必用）；该区成型的库地址照常进 B 类扫描 |
| `--max-gap N` | movw/movt 之间允许隔几条指令，默认 6 |
| `--no-data-scan` | 跳过 B 类扫描 |
| `--bss` | 模块 bss 大小（默认 0） |
| `--replay 偏移:长度` | 原位替换区 |
| `--replay-jump 地址` | replay 区尾部跳去的运行时地址 |
| `--replay-head hex` | replay 前段要写的字节（被 patch 指令的等价重放） |
| `--lenient` | 关严格模式（不推荐） |
| `--report 路径` | 输出 markdown 移植报告 |
| `--out` | 产物路径；不给则不落盘 |
| `--dry` | 只分析 |
| `--addr-book 路径` | 地址台账 json（默认 `modkit\used_addrs.json`）：出包后记录本模块占用的 hook 区间；转换前先查，与已有模块冲突 → 严格模式拒绝（返回码 4） |
| `--no-book` | 不读不写地址台账（跳过冲突检查与记录；回归自测用） |
| `--book-import MOD[::NAME]` | 把已有 `.mod` 的 hook 占用导入台账（可重复；`::NAME` 给台账起别名，防同名覆盖） |
| `--book-list` | 打印地址台账并退出（不需要 --payload） |

---

## 6. 严格模式拦什么（默认开，任一项不过 → 不写文件，返回码 4）

| 检查 | 拦住的问题 |
|---|---|
| 指令边界 | 替换块以外每条指令地址/编码必须原样（长度一变内部跳转全歪） |
| 所有 `ldr.w` 命中池槽 | 池偏移算错会读到指令字节当地址 |
| 数据区全部登记 | B 类漏一个就是野指针 |
| 数据区值已改写 | 登记表与内存值不一致 |
| 库归属 | 池槽/hook/登记值必须落在声明库 `[ref_lo, ref_hi)` |
| adr 残留 | `adr` 指向的库地址还有没登记的 |
| 重定位仿真 | 按 maps 实测基址回算，每条都要落回该库映射 |
| 容器校验 | 跑 adapter 的 `smod.validate_payload`（结构/FNV/RLC1） |
| on 入口返回值 | 裸 `bx lr` → core 判失败 |

### core 的验收规则（最容易漏）

```
blx r3            ; on(code_base + on_offset)
lsls r2, r0, #0x1e
bne  成功          ; bit0/bit1 任一为 1
```

**判据：`on()` 返回 `r0 & 3 != 0`。** 结构再对、code 再正确，返回 0 也会被立刻 `mod_off`。
现场特征：`mod_loader.log` 里 `mod_on` 紧跟 `mod_off`；相机不崩，但 MENU → Mods 里该模块禁用、点不开。
对策：`--on-stub`，或手工让入口执行 `03 20 70 47`（`movs r0,#3; bx lr`）。

### 它发现不了的

- **maps 与 payload 不同会话**（自检用同一份 maps 回算，永远自洽）—— 只能人工保证；
- **hook 地址选错**（字节形状可能仍合法）；
- **payload 自身逻辑 bug**。

---

## 7. 四条铁律（本项目踩过的真实故障，务必对照 KNOWN_BUGS.md）

| 编号 | 症状 | 根因 | 规矩 |
|---|---|---|---|
| **M-39** | 第 2 页显示成第 1 页元素的副本 | 记录指针写成了 `缓冲基址+4`，跳过 4 B tag | 指针指向**缓冲基址**（含 tag `0x7E00802A`），载荷从 tag 起算 |
| **M-40** | 修完 M-39 用 SD 加载又复发（RAM 验证不复现） | `on()` 里残留 `subs r4,#4`，真路径把载荷整体前移 4 B | on() 里的数据偏移必须与 payload 内偏移**逐字节一致**；加反汇编断言 |
| 对齐 | 装载后乱跳 / 读到指令字节 | code 长度、池偏移、载荷起始未 4 对齐 | 一律 4 对齐 |
| 命名 | 模块名乱码或被拒 | 名字非 UTF-8 / 超 32 B / 无 NUL | `"水平仪同显".encode("utf-8")`，留 NUL |

另外两条经验：
- **默认开启**靠 `flags=0xC`（`FLAG_RELOC|FLAG_AUTO_ON`）。`AUTO_ON` 的语义是 core 首次列出该文件时自动 toggle 打开一次（日志 token `auto_on`），不是每次开机强制。
- **RAM 验证通过 ≠ 模块路径通过**。M-40 就是因为 python 直写缓冲绕过了 `on()`。任何改动都要走一次「SD 加载真路径」。

---

## 8. 部署与回滚

```powershell
# 只看不写
& $py mt2mod.py ... --dry

# SD 卡（正式用法）
Copy-Item build\Xxx.mod E:\mods\ -Force
Get-FileHash E:\mods\Xxx.mod -Algorithm SHA256   # 回读比对，读卡器偶发瞬断要重写
# 安全弹出 → 插回 → 装电池冷启 → MENU → Mods
```

- 前提：机身已装 [yyffqq261020-yu/sony-a7c-fw203-adapter](https://github.com/yyffqq261020-yu/sony-a7c-fw203-adapter)（FW 2.03 的 `a7c_boot`/`core`/`mods` 加载环境）。
- 回滚：删 `mods\` 里该文件 → 拔电池冷启。**同名旧文件一定要删/换**，否则旧版会继续被加载（本项目就被 SD 上残留的 `05b01bd8` 版坑过一次）。
- RAM 快速验证（不写卡）：`tools\ram_diag_install.py --mod build\Xxx.mod --magic 0x........`，收工 `ram_diag_uninstall.py`。

---

## 9. 常见失败

| 现象 | 原因 | 对策 |
|---|---|---|
| `ldr.w 池不可达` | payload 太大，池超 +4095 | 缩短 payload 或前移池 |
| `payload 长度不是 4 的倍数` | 池无法对齐 | 末尾补 `nop` |
| B 类 0 处但确实有数据 | 没有 `adr` 指向 | `--data lo:len` |
| `hook 原厂字节不像函数序言` | maps 不同会话 / 地址选错 | **先怀疑 maps** |
| `mod_on` 后紧跟 `mod_off`，点不开 | on 返回 bit0/bit1 全 0 | `--on-stub` 重新打包 |
| `ref_lo > maps 基址` 警告 | 两者不同会话 | 核对 maps |
| 装上去菜单报错/卡死 | 漏了 B 类指针 | 拔电池回退，看 `--dry` 归类段 |
| 改了代码但症状没变 | SD 上还留着旧 `.mod` | 删旧文件，回读哈希确认 |

---

## 10. 已知限制

- 只处理 **Thumb-2**，ARM 模式不支持；
- 池只有一段：payload + 池须被 12 位 imm 覆盖（约 4 KB 内）；
- `movw` 间隔超过 `--max-gap` 会抓不到（只提示、不阻止），看到提示请手工确认；
- B 类只用 `adr` 作种子：纯 `ldr [pc]` / `add` 引用的表扫不到，必须 `--data`；
- 容器常量（`HEADER=68`、`HOOK=40`、`FLAG_RELOC=4`）是 A7C FW 2.03 实测值，换固件先用 `--ref-from` 继承，再不对就查 core 解析代码。
---

## 11. 地址台账（used_addrs.json）—— 避免下一个模块占用同一个位置

- 每个 `--hook` 会把目标函数入口前 `patch_size` 字节改写掉 ＝ **占用**了 `库名+库内偏移` 的 `[off, off+size)` 这段内存。
- 成功出包（写了 `--out`、非 `--dry`）后，mt2mod 自动把本模块的占用区间记进台账（`--addr-book`，默认 `modkit\used_addrs.json`），顺带登记它重定位引用到的库地址（`refs`，仅供参考，不算占用）。
- **下次转换先查台账**：新模块任一 hook 区间与台账里其它模块的占用区间相交 → 打印 `[冲突]`，严格模式判失败（返回码 4，不写文件）。主键是 `(库名, 库内偏移, 长度)`，与每次开机的 ASLR 基址无关；`rt` 字段只作当次会话参考。
- 同名模块视为同一模块的新版本：允许覆盖旧条目（旧占用作废）；`--lenient` 时冲突只告警不拒绝。
- 不是本工具出的 .mod（官方/别人做的）也能收录：`mt2mod.py --book-import X.mod`（同名可写 `X.mod::别名`）。查看：`mt2mod.py --book-list`。
- 已种入（2026-12-19）：Menu Touch Full（2172 B 自建版）、水平仪同显（DualHud203）、Aspect Crop、Look Picker、屏幕校色、快门音效、Menu Touch Full 官方。
- 不想要台账：`--no-book`（`selftest.py` 基线回归已加 `--no-book`，不会污染台账）。
