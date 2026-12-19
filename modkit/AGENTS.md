# AGENTS.md —— 给 AI 的自修/自建说明（A7C FW2.03 SMOD v2 模块）

你是一个能读代码、能跑命令的 AI。你的任务只有两类：

- **修**：现有模块/转换工具出了问题 → 按本文件定位根因、改掉、重新出包、自检通过。
- **建**：要做一个新模块 → 选对路线、按不变量写、自检通过、给上机步骤。

本文件是入口。**不要凭猜**：每一条结论都对应 `spec.json` 里的机器可读规则、`MT2MOD.md` 里的细节、或 `check_mod.py` 的校验结果。

---

## 0. 仓库地图（先看这里）

| 路径 | 是什么 | 你能改吗 |
|---|---|---|
| `modkit/mt2mod.py` | payload `.bin` → `.mod` 转换器（改的是**输出**，不是它） | 仅当 bug 在工具本身时；改完必须跑 `selftest.py` |
| `modkit/check_mod.py` | 独立校验/摘要器（纯标准库） | 否（它是裁判，不是选手） |
| `modkit/spec.json` | SMOD v2 容器机器可读规格 + 常量 + bug 台账 | 否 |
| `modkit/selftest.py` | 回归自测：复现 MenuTouch 基线并校验 | 否 |
| `modkit/used_addrs.json` | 地址台账：各模块占用的 hook 区间（lib+off），出包自动记录、下次转换自动查冲突（`--book-list`/`--book-import`/`--no-book`） | 自动维护，别手改 |
| `modkit/MT2MOD.md` | 人读详细手册 | 可补充（追加踩坑记录） |
| `modkit/README.md` | 一页速查 | 可补充 |
| `tools/build_dualhud203_mod.py` | **从零构建**路线参考实现（手写 code + 2896 B 载荷） | 复制一份到工作目录再改，别改原件 |
| `docs/KNOWN_BUGS.md` | 全部历史 bug 台账（M-35…M-40） | **每次修完必须追加一条** |
| `fw/` | 固件解包件（libObj.so 等），**只读** | 绝不可改 |

工作目录约定：所有产物写到 `modkit/_out/` 或你自己的 `build/`，不要写进 `fw/`、不要覆盖 `build/DualHud203.mod`（真机验收版，sha `efd7ad82…`）。

---

## 1. 环境

```powershell
$py = "C:\Users\ccchf\WorkBuddy\2026-12-14-00-37-53\a7c-adapter\.venv\Scripts\python.exe"
# 需要 capstone（已装 5.0.7）；check_mod.py 纯标准库随便哪个 python 都能跑
```

没有 venv 时：`python -m pip install capstone`。`check_mod.py` 和 `spec.json` 不依赖第三方库。

---

## 2. 硬性不变量（违反任何一条都是废包/砖包）

逐条对应 `spec.json` 的 `container.constraints` 与 `smod.py` 的校验：

1. 头部 68 B，magic `0x444F4D53`，version `2`，flags 只能是 `4|8|16|32` 的组合，`ACTION(16)` 与 `SUBMENU(32)` 不能同时开。
2. `name`：UTF-8，含结尾 NUL 共 ≤32 B，NUL 后必须全零，非空，可打印。中文 5 字名安全。
3. `code_size`：>0、**4 字节对齐**、`code_size + bss ≤ 1MB`；`code_fnv1a32` 必须等于 code 区 FNV-1a 32。
4. `on_entry` / `off_entry`：0 或 Thumb 偏移（奇数且 `< code_size`）。
5. hook（最多 8 条，40 B/条）：`target` 偶地址 ≥0x100000；`patch_size` 偶 2..16；`padding` 全零；`original`/`template` 超过 `patch_size` 的字节全零；`fixup` 为 `0xFF` 或（偶数且 `fixup+4 ≤ patch_size`）；`fixup` 处的 u32 = `(code偏移 | 1)` 且 `< code_size`。
6. RLC1（`flags&4` 时）：位于 code 之后。`magic 0x31434C52`，`1 ≤ nlib ≤ 8`，`nrel ≤ 1024`；库名 ASCII 叶子名、不重复、区间不重叠；重定位字 `= (lib_index << 24) | code_offset`，`code_offset` 4 对齐且不重复，其处 u32 字面值必须落在该库 `[ref_lo, ref_hi)` 内。
7. RLC1 末尾 4 B 是该表从 magic 起到最后一条重定位的 FNV-1a 32。
8. **每条 hook 的 target 必须整体落在某个声明库的 `[ref_lo, ref_hi)` 内。**
9. **core 验收：`on()` 返回 `r0 & 3 != 0`**。裸 `bx lr` 会被立刻 `mod_off`（Mods 里点不开）。默认用 `--on-stub`（`03 20 70 47` = `movs r0,#3; bx lr`）。
10. 重定位公式：`stored = ref_lo + 库内偏移`；运行时 `runtime = 本次库基址 + 库内偏移`。所以 code 里的地址必须是**链接地址**，不是某次会话的运行时地址。

---

## 3. 两条构建路线：先选对

```
你的输入里有「现成的 RAM 注入 payload .bin」吗？
├─ 有  → 路线 A：mt2mod.py 转换（见 §4）
└─ 没有，要手写指令/注入记录  → 路线 B：复制 build_dualhud203_mod.py 改（见 §5）
```

两条路都要在同一处收尾：`check_mod.py` 判 OK + 记录 sha256 + 写入上机说明。

---

## 4. 路线 A：转换流程（mt2mod）

```powershell
# A1. 先 --dry 看归类（不写盘）
& $py modkit\mt2mod.py --payload X.bin --maps maps.txt --lib-root fw `
    --ref-from <已知能跑的.mod> --hook 0x<运行时地址>:<patch字节>:<入口偏移> `
    --on 0x<off> --on-stub --flags 0xC --name "模块名" --dry
# A2. 归类满意后出包 + 报告
...同上... --out modkit\_out\X.mod --report modkit\_out\X.report.md
# A3. 独立复核
& $py modkit\check_mod.py modkit\_out\X.mod
```

`--dry` 输出里要人工/程序化确认三件事：
- `A 类`（movw/movt 改写成 ldr.w）与 `B 类`（数据指针）数量是否符合预期；
- 「不处理」列表里有没有本该是地址的东西（形如 `0x06xxxxxx`、`0x15xxxxxx`、`0x17xxxxxx` 的库地址）；
- 有没有「注意」行——尤其 `movw` 在 `--max-gap` 边界外，看到就 `--max-gap 12` 重跑对比。

`--hook` 三元组的来历：`运行时地址` 从 payload 源码/反汇编拿；`patch字节` = 被覆盖的原函数前几条指令长度（偶、2..16，通常是 `blx` 跳板 8 或旧 `b.w` 的 12/16）；`入口偏移` = payload 内对应入口的偏移。

---

## 5. 路线 B：从零构建（参考 `tools/build_dualhud203_mod.py`）

复制它为起点，保留它验证过的骨架：

```
布局： [header 68B][hook 记录 ×N][code（含 pool 与 on 桩）][RLC1 表+FV]
code 内约定： pool @0x200（字面池，每槽 4B，4 对齐）
             payload @0x300（整块 4 对齐；若含 4 B tag，记录指针指向 payload 起始含 tag）
             on() @0x180 起（以 03 20 70 47 返回 3）
hook 跳板： fixup 处 u32 = (code 偏移 | 1)
RLC1 槽：  把每个 code 里的库地址改成 ref_lo+偏移，并在重定位表登记 (offset, lib)
```

要点（都是踩过的）：
- pool 槽里写的是**链接地址**，不是运行时地址；hook 原厂字节从 `fw/` 里按 target 的库内偏移读。
- `on()` 里的数据偏移必须与 payload 偏移**逐字节一致**（M-40：残留 `subs r4,#4` 会前移 4 B）。
- 记录指针指缓冲**基址**（含 tag），不是 `+4`（M-39）。
- 改完立刻 `check_mod.py` 看每一条重定位的实际字面值是否落在声明区间（校验器会列出来）。
- 若地址在库 rw 段之后的匿名 .bss 扩展里，`owner_of()` 认不出来；路线 B 要手工把该槽写进 RLC1（路线 A 用 `--extra-reloc 偏移:库名:库内偏移`）。

---

## 6. 自修决策树（症状 → 根因 → 动作）

**循环**：复现 → 定位 → 改 → 重出 → `check_mod.py` → 回归 `selftest.py` → 记录到 `docs/KNOWN_BUGS.md`。
最多迭代 5 轮；每轮必须改变一个明确假设，禁止同一假设重复试。

| 症状 | 最可能根因 | 动作 |
|---|---|---|
| 严格模式返回码 4，提示 `on 入口 ... 是裸 bx lr` | core 判据 `r0&3 != 0` | 加 `--on-stub`（或 `--stub-at` 指向空闲区）重出 |
| `ldr.w 池不可达` | payload 太大，池 > +4095 | 缩短 payload / 前移池；或拆成两个 hook |
| `payload 长度不是 4 的倍数` | 池无法 4 对齐 | payload 末尾补 NOP（`00bf`）到 4 的倍数 |
| `B 类 数据区指针 0 处` 但确实有数据 | 没有 `adr` 种子 | `--data lo:len` 显式指定，`--dry` 看归类数变对 |
| `hook 原厂字节不像函数序言` | **先怀疑 maps 不是同会话**，或 hook 地址错 | 重新在同一次开机抓 maps；核对 hook 地址来自当次 payload |
| `ref_lo > maps 基址` 警告 | ref-from 与 maps 口径不同会话 | 换成同固件真能跑的 ref；核对两边的库区间 |
| `Rebuild` 后第 2 页出了第 1 页的复制品 | M-39：指针写成了 `基址+4` | 指针改回缓冲基址，payload 从 tag 起 |
| 修了 M-39 后 SD 加载又复发（RAM 验证不复现） | M-40：`on()` 里 `subs r4,#4` | 删掉该指令，加反汇编断言（`on` 内偏移==payload 偏移） |
| 模块名乱码/被拒 | 名字非 UTF-8、>32 B 无 NUL、NUL 后有脏字节 | `name = "中文名".encode("utf-8")`，`ljust(32,b"\0")` |
| `mod_loader.log` 里 `mod_on` 紧跟 `mod_off`，Mods 点不开 | on 返回 bit0/bit1 全 0 | 同第 1 行：`--on-stub` |
| 改了代码但相机行为没变 | SD 上还留着旧的同名 `.mod`（STALE-SD） | 删旧文件重拷，回读 `Get-FileHash` 与本地一致 |
| 装载后崩溃/野指针，但本地自检全绿 | maps 与 payload 不同会话（MAPS-SESSION，工具无法自检） | 只能人工保证同会话；先用 hook 原厂字节像不像序言做弱检查 |
| data 段里某些指针没被识别（.bss 匿名段） | `owner_of()` 认不出匿名映射 | `--extra-reloc 偏移:lib:库内偏移` 强制登记（或构建器手工加 RLC1 槽） |
| `movw` 被隔断没识别 | 超过 `--max-gap` | `--max-gap 12` 重跑对比归类数 |
| 装了模块菜单卡死/报错 | 漏 B 类指针 | 拔电池回退；`--dry` 归类段逐个核对「不处理」中的库区间值 |

> 任何时候你觉得「这 bug 好像见过」——**先去 `docs/KNOWN_BUGS.md` 和上面的表里查**，不要从零再试。已证死的路（详见 KNOWN_BUGS）：给 `0x108470` 加 Thumb 位、`vu2+0x1B5FD6` 改 `0021→0121`、`GEN_IconLevelBar::setLevel`、`0xD1153927` 克隆母版、换 mode id 等。

---

## 7. 自检收尾（每次出包后必做，缺一不可）

1. `& $py modkit\check_mod.py <你的.mod>` → 必须 `结论 OK`，且打印的 hook / 重定位条数与预期一致。
2. `selftest.py` → 必须 pass（说明工具本身没被改坏、回归基线未被破坏）。
3. 报出：文件大小、sha256、名字、flags、hook 数、重定位数。
4. 更新 `docs/KNOWN_BUGS.md`：新增 `M-XX` 条目（症状 / 根因 / 修法 / 如何验证）。
5. 给上机步骤：拷到 SD `mods\` → 回读哈希 → 安全弹出 → 冷启 → `MENU → Mods` 应出现 `名字` 且为 ON（若 flags 含 AUTO_ON）。

---

## 8. 三条纪律

- **不猜，先复核**：换方向前先核对上游/已有台账；同一假设连续两次无效就换假设并在报告里写明。
- **RAM 验证通过 ≠ 模块路径通过**：任何 code 改动都要按 SD 真路径跑一遍（这就是 M-40 的教训）。
- **写卡/写机身要用户确认**：改文件、出包、跑校验随便做；拷 SD 卡前回读校验；绝不动 `fw/`。不把任何 token 写进仓库。