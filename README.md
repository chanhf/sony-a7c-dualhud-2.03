# sony-a7c-dualhud-2.03

Sony **ILCE-7C（α7C）FW 2.03**：把「直方图 + 实时水平仪」同屏显示在第 2 页（原直方图页）。
交付形态是 **SMOD v2 模块 `DualHud203.mod`**（SD 卡 `mods/` 加载，菜单名「水平仪同显」，`AUTO_ON` 默认开启），
同时保留纯 RAM 注入的验证通道。**不刷固件、不改 flash，断电即恢复原厂。**

- 机身：ILCE-7C，FW `2.03`，build `39119_08.2026013101`，SoC `CXD90045`
- 目标进程：`im.elf`，宿主库 `libObj.so` / `viewUnified2.so`
- **适用环境（Mods 加载器/适配层）**：[yyffqq261020-yu/sony-a7c-fw203-adapter](https://github.com/yyffqq261020-yu/sony-a7c-fw203-adapter) —— 本 `.mod` 的 SMOD v2 容器、RLC1 重定位、`AUTO_ON` 语义与 `mods/` 加载均按该适配器的 FW 2.03 环境编写与验证；机身请先装好它的底座再使用本模块。
- 产物（最新 v2「顶替版」）：`build/DualHud203.mod`（4372 B，sha256 `5d73a35424a16db251dfeff68a4e81f28270e3a0608b2ad595598382a68590e2`，code 3936 B，6 hooks，13 relocs）——**离线 check_mod/校验通过，已拷 SD 卡，待真机验收**
- 上一真机验收版：`build/DualHud203_shift4132.mod.bak`（4132 B，sha256 `0da50501…dd34e0`，4 hooks，H1 里 shift_wl 把 78 个几何字段 -26）；进第 2 页有 ~1 秒「先低再跳正位」
- 状态：v1（4004 B）/ shift4132（位置修正）均**真机验收通过**；最新 v2（顶替版）尚未上机验证

> 本仓库只包含**我们自己写的脚本、汇编、结论文档与生成物**，不包含任何 Sony 固件或二进制。
> 构建/分析需要的固件文件（`libObj.so` / `viewUnified2.so` / `viewStlrec.uxc`）请自行从自己的机身固件解包到 `fw/`。

---

## 一、上下游关系（Upstream / Downstream）

### 上游链条

```
AlphaPrism-dev/prism-research（原 ivica00/bionz-x-research）   ← 最上上游：方法论 / QEMU 与版式类表取证
  └── 1219864497a-tech/A7R3A-expanded-menu                     ← 双显直接上游
        │   a7r3_dual_hud.c（四钩子）、gen_dual_hud_payload.py（记录层改元素 / 重排）
        │
  同代 A7C 2.03 容器与工具层：
     ├── waisiwei17/sony-a7c-open-plugin        ← mlv2 core / SMOD v2 容器 / Mods 菜单加载器
     ├── yyffqq261020-yu/sony-a7c-fw203-adapter ← FW 2.03 适配层 + smod.py 读取校验器
     └── chanhf/sony-a7c-menu-touch-2.03        ← 同代触摸项目：RAM 注入通道 / 会话工具 / 验证方法学
  其他机型对照（A7M3 / ZV-E10 / A6400）只用于复核，无直接代码；资料在 prism-research 里。
```

| 角色 | 仓库 | 我们从它这里拿了什么 |
|---|---|---|
| 上游（最上） | [AlphaPrism-dev/prism-research](https://github.com/AlphaPrism-dev/prism-research)（原 `ivica00/bionz-x-research`） | 方法论（换方向先复核上游、证伪再上溯）；.text 零区当洞穴的做法；基址永远从 `/proc/<pid>/maps` 现读（每次开机不同）；A6400/ZV-E10 的版式类表取证 |
| 上游（双显直接） | [1219864497a-tech/A7R3A-expanded-menu](https://github.com/1219864497a-tech/A7R3A-expanded-menu) | 双显核心思路：**改记录里元素 id，让同一页出现两个元素**（本仓库落成 S01）；`patch_viewstlrec()` / `gen_dual_hud_payload.py` 的记录解析与重排算法；四钩子结构（但我们逐条复核后：A7C 没有 layout mode 5、`UserGetLayoutMode` 无调用点 → 这条路在 A7C 被证伪，只保留"记录层"这一条） |
| 上游（模块容器/加载器） | [waisiwei17/sony-a7c-open-plugin](https://github.com/waisiwei17/sony-a7c-open-plugin) | SMOD v2 容器字节布局、RLC1 重定位、`flags` 语义（`src/mlv2/core.c`：`AUTO_ON=8` = 首次列出该文件时自动打开一次）；Mods 菜单 |
| 上游（2.03 适配层） | [yyffqq261020-yu/sony-a7c-fw203-adapter](https://github.com/yyffqq261020-yu/sony-a7c-fw203-adapter) | `smod.py` 严格读取/校验器（FNV、RLC1、hook 表）、SD 安装与启动链 |
| 同代参考 | [chanhf/sony-a7c-menu-touch-2.03](https://github.com/chanhf/sony-a7c-menu-touch-2.03) | A7C 2.03 的 RAM 注入通道（本仓库 `ram/` 的会话/客户端写法照它）、"桩放 .so `.text` 零区"、逐变量验证与 KNOWN_BUGS 台账方法学 |

### 本仓库（下游）

```
chanhf/sony-a7c-dualhud-2.03   ← 你在这里
```

与上游的差异：

- A7R3A 固件里存在一个「直方图 + 水平仪同体」的版式类，上游只是把页面切到那个类（模式 4→5）。
  **A7C 固件没有这个类**（拍摄记录视图只有四个类：水平仪 / 直方图 / EVF 水平仪 / EVF 直方图），
  所以只能在**记录层**做同屏：直方图页（resID `0x0200802A`）保持直方图元素，另把 `0x99AD7B65` 的元素换成水平仪元素 `0x94C9CEA8`（S01）。
- 同屏后水平仪是"死图"：页 2 的控件表里 `getWidget(0xEDED9606)` 返回 NULL，`setAngle(x,y)` 没人喂。
  本仓库用 `vu2+0x244C7C`（wrap 内 getWidget+cast）钩子兜底拿到页 2 上新建的 `PAS_WaterLeveling` 实例，
  并在 `vu2+0x8450A8`（`WL_setAngle`）与 `vu2+0x844EE8`（`WL_dtor_full`）上缓存/清理该指针，
  让页 2 原本每帧调用的 `vt[0x1b4]=setAngle(x,y)` 真正喂到它 → 水平仪随倾斜动起来（DIAG15 旁路方案）。

### 下游登记

目前**没有**已知的下游项目。如果你基于本仓库做了别的机型 / 固件移植，欢迎开 issue 或 PR 在此登记：`机型 - 固件 - 仓库地址`。

---

## 二、已实现（真机验收）

| # | 功能 | 状态 |
|---|---|---|
| 1 | 第 2 页「直方图 + 水平仪」同屏 | ✅ |
| 2 | 第 2 页水平仪随相机倾斜实时变化 | ✅ |
| 3 | 第 1 页 / 第 3 页原厂行为不变（第 3 页原生活水平仪照常） | ✅ |
| 4 | SMOD v2 模块：SD `mods/` 加载，菜单名「水平仪同显」，首次自动开启 | ✅ |
| 5 | 纯 RAM 注入验证通道（不写卡也能测） | ✅ |

---

## 三、机制（最新 v2 为 6 个钩子，全部先重放原厂指令再回跳）

H0–H3（v1 / shift4132 / v2 都有）：

| 钩子 | 位置 | 打掉 | 作用 |
|---|---|---|---|
| H0 | `libObj+0x5E979A` | 12 B（`bl Ctor` + 两条 `add.w`） | 建版式取记录点：`Ctor(dst,id)` 之后若 `id == 0x0200802A` 且 armed → 把记录指针 `[r0]` 换成 `libObj+0x1468000` 的载荷缓冲 |
| H1 | `vu2+0x8450A8` | 8 B（`WL_setAngle` 开头） | 把 `r0(this)` 存进便签 `+0x0C`（wlptr 缓存）；shift4132 版还在 armed 且 `[r0+0xA2]==67` 时把 78 个几何字段 -26（v2 保留简化只计数） |
| H2 | `vu2+0x844EE8` | 8 B（`WL_dtor_full` 开头） | 若析构的 `this == wlptr` → 清 0（防悬垂） |
| H3 | `vu2+0x244C7C` | 10 B（`mov r4,r1; blx 0x186864(getWidget); blx 0x185e88(cast)`） | cast 结果为空且 armed → 用缓存的 wlptr 兜底当 r0 返回；后续原代码自己 `ldr r3,[r0]; ldr r3,[r3,#0x1b4]; blx r3` 调 `setAngle(x,y)` |

v2「顶替版」新增（目的：把上移提前到「切页过渡帧」之前，消掉 ~1 秒先低）：

| 钩子 | 位置 | 打掉 | 作用 |
|---|---|---|---|
| H4 | `vu2+0x844D88` | 8 B（WL 绘制入口 `draw`） | 命中计数 + 调 shift_wl（`[this+0xA2]==67` → 78 字段 -26），过渡帧第一次画之前就顶到 41 |
| H5 | `vu2+0x244CAE` | 12 B（`blx 0x185e88(cast); mov r4,r0; cbz; vmov s15,r8`） | lookup==NULL 且 armed、wlptr!=0、`*wlptr == WL 虚表` 时用 wlptr 顶替 r0/r4 回 `0x244CBA`，让原码自己调 `vt[0x20]`（= `libObj+0x613750` → `ux::gfxeng::Element::setLocalPos`）设 (147,41)；否则走原路径（空回 `0x244CDE`） |

> 4064 B 实验包（别人用 AI 在我们旧 v1 上改的，已弃用）与我们 v2 同路，但它在刷新链里 `open/write/fsync/close` 写 `/tmp/jiritsu/dh4.log`、名字带 UTF-8 BOM、计数器与 H3 共用 `+0x10`（见 M-43/M-46）。

**载荷（S01 同屏记录）**：`[4B tag 0x7E00802A][2892 B slot 0x2A 记录]`，只改记录里 4 个字节——
`rec+0x42C`（控件 `0x99AD7B65` 的公共元素）从 `0xED8B542C` 改为 `0x94C9CEA8`（水平仪元素）；
`0xD1073927` 的直方图元素 `0x70B9EA19` 原样保留。缓冲放 `libObj+0x1468000`（.bss 尾）。
**记录指针必须指向缓冲基址（含 tag）**，指向 `+4` 会解析错位、第 2 页变成第 1 页元素副本（见 M-39/M-40）。

**便签** `libObj+0x1468C00`（64 B，主机可读可改，无需重装）：

| 偏移 | 含义 |
|---|---|
| +0x00 | magic `0x32444844`（'DH2'） |
| +0x04 | armed（1=换记录+旁路生效） |
| +0x08 | `setAngle` 调用计数 |
| +0x0C | wlptr（当前水平仪实例指针） |
| +0x10 | 旁路（H3 兜底）次数 |
| +0x14 | 换记录（H0 生效）次数 |
| +0x18 | h4hits（v2：draw 入口命中次数） |
| +0x1C | h5_calls（v2：0x244CAE 调用数） |
| +0x20 | h5_null（v2：lookup NULL 次数） |
| +0x24..+0x30 | ring[4]（v2 探针：最近 4 个事件 `(x&0xFFFF)<<16\|(y&0xFFFF)\|bit31(非空)`） |
| +0x34 | ring_idx |
| +0x38 / +0x3C | first_evt / first_null（v2 探针：首个事件 / 首个 NULL 事件） |

**`on()`**（v1/shift4132）：写 magic 回读自检 → 从 `code+0x300` 拷 2896 B 载荷到 `libObj+0x1468000` → 清计数并置 armed=1 → 返回 3。
**`on()`**（v2）：布局 POOL 0x2E0（16 槽）/ SHIFT_OFF 0x320 / PAYLOAD_OFF 0x410；`on()` 从 `code+0x410` 拷 0xB50 B 载荷到 `libObj+0x1468000`，清 +0x08..+0x3C，写 magic，armed=1，返回 3。
**容器特性**：name=`水平仪同显`，flags=`0xC`（`RELOC(4) | AUTO_ON(8)`，AUTO_ON 依据上游 `src/mlv2/core.c`：首次列出该文件时自动 `toggle` 打开一次）。

---

## 四、踩过的坑（务必先看 `docs/KNOWN_BUGS.md`）

- **M-35**：`0x186864` / `0x185e88` 是 **ARM 态 PLT 贴片**，必须传**偶地址** `blx`（带 Thumb 位会切 ARM 态直接崩）。
- **M-39**：记录指针写成"缓冲+4"（跳过 4B tag）→ 第 2 页显示成第 1 页元素副本。
- **M-40**：`on()` 里残留 `subs r4,#4` → SD 加载真路径把载荷前移 4 B，同样症状复发；
  RAM 验证没暴露是因为当时用 python 直接写缓冲绕过了 `on()`。**改了 pool 语义要同步查所有引用它的函数**。
- **B73**：`libObj+0x1480000` / `0x1192A00` 会被切页清零；`0x1468000 / 0x1469000 / 0x1468C00` 本机验证稳定。
- **M-29/M-30**：`getWidget` 的 key 槽规则（同一 id 命中两次判 null）；页 2 上 `0xEDED9606` 查不到 → 才有 H3 兜底。
- **M-41～M-44**：页 2 载荷建出的水平仪比页 3 原生低 26 px（LTRB 147,67,493,413 vs 147,41,493,387）；`shift_wl`（H1 里把 78 个几何字段 -26）修位置，但进页有 ~1 秒「先低再跳正位」（刷新回调在切页过渡结束后才启动）。
- **M-46**：探针实测 `0x244C9C` 原生 setPosition 传的就是 (147,41)（页 2 因 lookup NULL 被跳过）；运行时 WL 虚表 `+0x20=libObj+0x613750` → `ux::gfxeng::Element::setLocalPos(Vector2 const&)`（并非空槽）。v2 的 H5 就是拿 wlptr 顶替让原码自己调它。

---

## 五、目录

```
a7c-dualhud/
├─ README.md
├─ DELIVERY.md            项目完整交付记录（时间线 / 结论 / 复盘）
├─ docs/                  文档与 KNOWN_BUGS.md 台账（01..20 + MODULE_SPEC.md 等）
├─ tools/                 离线分析、payload 生成、模块构建器（最新：build_dualhud203_probe.py → v2 顶替版；旧：build_dualhud203_mod.py → 4132 版）
├─ ram/                   RAM 注入验证驱动（注入/卸载/会话客户端，照 menu-touch 项目）
├─ src/                   探针汇编源码（.S）
├─ offsets/               已确认偏移与常量（JSON）
├─ out/                   生成物：候选 payload / 采样日志
├─ build/                 构建产物：DualHud203.mod（正式模块）与历代 DIAG*.mod
└─ deploy/                部署辅助
```

> 另有独立工具包 **`modkit/`**（SMOD v2 模块制作套件：`mt2mod.py` payload→模块转换器、`check_mod.py` 校验器、`selftest.py` 回归、`AGENTS.md` 给 AI 的自修/自建说明、`spec.json` 容器规格）。见 `modkit/README.md`。

## 六、构建与自检

需要：`fw/` 下放自己解包的 FW 2.03 三件（`libObj.so`、`viewUnified2.so`、`viewStlrec.uxc`）；
Python 环境装 `keystone-engine`、`capstone`，并让构建脚本能 `import smod`（来自 a7c-fw203-adapter 的 `smod.py`）。

```powershell
python tools\build_dualhud203_probe.py
# 输出：build\DualHud203_probe.mod（v2 顶替版，4372 B）→ 复制成 build\DualHud203.mod 上卡
# 旧 4132 版：python tools\build_dualhud203_mod.py
```

构建脚本自带自检：
1. 载荷自检：slot 0x2A 记录 2892 B，`rec+0x20F == 0x70B9EA19`（直方图不动）、`rec+0x42C == 0x94C9CEA8`（水平仪元素）；
2. 各钩子的原厂字节与 `fw/*.so` 逐字节一致；
3. 跳板：capstone 在真实链接地址反汇编验证取字落点 = `target+fixup`（H0/H5 是 %4==2 的 fixup=6 形状）；
4. pool 池全部 ldr 落点校验；
5. `smod.validate_payload` 全容器校验（结构/FNV/RLC1），另可用 `D:\fw203\modkit\check_mod.py` 独立复核。

## 七、上机

**A. SD 卡模块（正式用法）**
前提：机身已装 [yyffqq261020-yu/sony-a7c-fw203-adapter](https://github.com/yyffqq261020-yu/sony-a7c-fw203-adapter)（FW 2.03 的 `a7c_boot` / `core` / `mods` 加载环境）。
把 `build\DualHud203.mod` 拷到 SD 卡 `mods\` → 安全弹出、插回、装电池冷启。
菜单 `MENU → Mods` 里应出现 **水平仪同显** 且首次自动为 ON（AUTO_ON）。
**回滚**：从 `mods\` 删掉该文件，拔电池冷启 —— 内存里的钩子/载荷/便签全随断电消失。

**B. 纯 RAM 注入（不写卡验证）**

```powershell
python tools\ram_diag_install.py --mod build\DualHud203.mod --magic 0x32444844
# 或者（支持 v2 的 --payload-off 0x410）：python tools\ram_install_dualhud.py ...
# 随后按 on() 效果写载荷与便签：把 mod 的 code[标记偏移:] 写到 libObj+0x1468000，便签 armed=1
```

然后切到第 2 页（切走再切回），应看到直方图 + 水平仪，倾斜相机水平仪跟着动；
读便签 `libObj+0x1468C00`：`swap`、`setAngle` 计数应持续增长、`subst` 为旁路命中次数（v2 另有 h4hits / h5_calls / h5_null）。

## 八、已知限制

- 仅适用于 **ILCE-7C FW 2.03（build 39119_08.2026013101）**，全部偏移都绑定该固件，不保证其它固件/机型。
- 需要机身已装 A7C 模块底座（`a7c_boot` / `core` / preload 引导，见 sony-a7c-open-plugin / sony-a7c-fw203-adapter）。
- 第 2 页以外的页面不动；EVF 版式不做。

## 九、许可与声明

本仓库为社区逆向/爱好者研究，与 Sony 无关；不含 Sony 固件。使用风险自负。
上游参考各自仓库的许可条款（`sony-a7c-open-plugin` 为 MIT 并标注 derived from bionz-x-research）。