# A7C 双显移植 · 交付总览（DELIVERY）

> 项目：把 ILCE-7C（A7C，FW 2.03）取景页做成「直方图 + 水平仪同屏」
> 手段：**只做 RAM 注入验证**，不写系统分区、不刷固件、不动启动链
> 状态：**已达成双显（S01，真机验收，不崩）**；水平仪**静态**（随倾斜变化未达成，原因已查清）
> 归档日期：2026-12-14

---

## 0. 一页速览

| 项 | 结论 |
|---|---|
| 目标机身 | ILCE-7C（A7C），固件 2.03 / `39119_08.2026013101` |
| 来源机制 | A7R3A（A7R3A-expanded-menu 的 `a7r3_dual_hud`） |
| 最终可用成果 | **S01**：第 2 页（直方图页）同时显示直方图 + 水平仪 |
| 改动性质 | 只改一条**版式记录里的 4 个字节**，通过 RAM 注入生效；**重启即恢复** |
| 未达成 | 水平仪**不随倾斜变化**（姿态数据链没接上；三条注入路线全部判死） |
| 风险 | 零写入分区；唯一副作用是切页/异常时 `im.elf` 崩溃 → **拔电池冷启即恢复** |
| 载荷 | `out/slot2a_dual.bin`（4 B tag + 2892 B 记录体） |
| 桩 | `out/probe_swap2a.bin`（46 B），挂在 libObj 的 `0x5E979A`（4 B `bl` → 洞穴） |
| 复现工具 | `ram/probe_e7.py stage --variant dual` → `install` → `status` |

---

## 1. 包内结构

```
a7c-dualhud/
├─ DELIVERY.md              ← 本文件（总览，建议先读）
├─ README.md                项目说明（历史版，含早期命令）
├─ docs/
│  ├─ 01..20-*.md           20 篇过程文档：对照、证据、方案、注入、崩溃分析、复核、复盘
│  └─ KNOWN_BUGS.md         **主台账**（1510 行）：B01–B80、S01、A-xx 判读、V-xx 验证、H/E 实验
├─ fw/
│  ├─ viewStlrec.uxc        版式资源原件（34,512 B，补丁基底，**必需**）
│  ├─ im.elf                进程二进制（23,240 B，用于认进程名）
│  ├─ libIMDB.so            相关库（36,460 B）
│  ├─ SHA256.txt            全部固件文件的 SHA-256（含未打包的两个大库）
│  └─ README-固件来源.md     大库为何未打包、如何重新取得
├─ offsets/
│  ├─ a7c-203.json          vaddr 级偏移/常量表（含 SHA、GOT 槽、未用靶子）
│  └─ a7c-203-ram.json      RAM 注入用的洞/便签/缓冲选址（早期一次实测值）
├─ src/                    全部 ARM Thumb 探针与桩汇编（probe_*.S、jmp8.S）
├─ ram/                    注入驱动（Python）：probe_e7.py 为最终可用的一版
├─ tools/                  只读分析工具（PLT/rtti/uxc/记录 diff/零区扫描等）
├─ build/                  交叉编译脚本（本机未装工具链，未用于真机）
├─ out/                    **全部生成物**：载荷、桩二进制、扫描日志、maps 快照
├─ host/                   上机辅助脚本副本（重连/轮询/提醒，来自 D:\fw203）+ README
├─ sessions/               关键会话证据：dh30（S01 成功）、dh71（B80 崩溃）的 state/maps/日志
└─ deploy/                 早期部署说明（历史）
```

**打包说明**：`fw/libObj.so`（21 MB）与 `fw/viewUnified2.so`（13.6 MB）**未打入压缩包**以控制体积；
两者的 SHA-256 与重新取得方式见 `fw/SHA256.txt`、`fw/README-固件来源.md`。其余文件全部原样归档。

---

## 2. 目标与硬约束（用户定的，全程遵守）

1. **只做内存注入验证**，不写 `/usr`、不 remount、不刷固件。
2. 基础启动链不改：bootloader、kernel、`bootin.elf`、`launch_shell.elf`、`im.elf`、`init`。
3. preload 不导出/不劫持 `dlopen`、`dlsym`、`malloc` 等加载器关键符号。
4. 所有高风险改动，先列改动清单 + 回滚路径 + 恢复演练；无备份无回路径不写。
5. 一次只动一个变量；写机身前先复述"改哪个文件、改成什么、失败会怎样"，得到确认再做。
6. 报 bug 必进台账；每次编译完先自检；每次换方向先复核上游。

---

## 3. 成果 S01 · 直方图 + 水平仪同屏

### 3.1 现象（真机验收）

第 2 页（原直方图页）**同时出现直方图与水平仪**，其余元素（底部三要素参数栏等）不缺；
切页、返回、反复进页均**不崩、不掉线**。水平仪是**静态符号**，不随相机倾斜变化。

验证记录：`docs/KNOWN_BUGS.md` 的 `## S01`、`## B55`、`## B56`、`## B75`。

### 3.2 载荷的字节级构成

作用对象：`viewStlrec.uxc` 中的 **槽 0x2A**（第 2 页读的那块记录）。

| 项 | 值 |
|---|---|
| 槽 | `0x2A`，文件 `0x38F8..0x444C`，记录体 **2892 B** |
| 运行时 tag | `0x7E00802A`（载荷前 4 B 就是它，小端 `2a 80 00 7e`） |
| 原内容 | `histo 0x70B9EA19 @0x3B07`、`common 0xED8B542C @0x3D24`；母版 `0xD1073927`、`0x99AD7B65` |
| 改动 | **仅 4 字节**：`0x99AD7B65` 的元素 `0xED8B542C` → `0x94C9CEA8`（水平仪元素） |
| 位置 | 记录内 `+0x42C..+0x42F`（= 文件 `0x3D24..0x3D27`），字节 `2C 54 8B ED` → `A8 CE C9 94` |
| 不动 | 两个母版本身、偏移表、尾部（`n=42`、`w_end=0x9FF`、`r_len=2892`）全部逐字节不变 |
| 生成器 | `tools/mk_slot2a_dual.py` |
| 自检 | 与原件比对：**全文件只有这 4 字节不同**（见第 14 节校验记录） |

要点：把**空闲母版**（`0x99AD7B65`，权重 0，原本无可见贡献）元素的 id 换成水平仪元素，
**不需要新增控件、不需要克隆母版、不需要改页面类**——这是 A7C 上唯一走得通的做法。

### 3.3 注入通道（为什么这样注入）

不写文件系统，只在 `im.elf` 进程内存里挂一个 46 B 的桩：

1. 在 libObj 的 `0x5E979A`（4 B 原码 `26 f0 55 ff`，即 `bl 0x610648`"按 id 取记录"）改成 `bl` 洞穴；
2. 洞穴在 libObj `.text` 的零填充区 `0x11919D2`（16,258 B 实测全零），
   桩逻辑：先调真函数取句柄 → 若请求 id == `0x0200802A`（第 2 页版式）→
   把句柄里的**记录指针**换成我们的缓冲区 → 计数++ → 返回；
3. 缓冲区放 **`libObj + 0x1192A00`**（`.text` 零区里，**切页不会被清**）。

> 关键坑（B73）：缓冲区绝对不能放 `.bss` 尾部（`0x1469000` 之类）——切页时会被 memset，
> 实验会变成"假阴性"。所以复现命令里必须显式 `ZV_BUF_OFF=0x01192A00`。

### 3.4 复现步骤（会话就绪后）

```powershell
cd D:\fw203\level_histo\a7c-dualhud

$env:ZV_SESSION = 'D:\fw203\sess_a7c_dhNN'          # 当次新建的会话目录
$env:ZV_BUF_OFF = '0x01192A00'                      # 必须用 .text 零区（B73）
$env:ZV_PROBE   = 'D:\fw203\level_histo\a7c-dualhud\out\probe_swap2a.bin'

python ram\probe_e7.py stage --variant dual         # 写缓冲区（写内存①）
python ram\probe_e7.py status                       # 只读：看补丁点/计数/缓冲 tag
python ram\probe_e7.py install                      # 挂桩（写内存②）
```

`install` 自带守卫，任一不满足即拒绝：

- 补丁点当前必须是 `26f055ff`（否则提示"E6 还挂着，先 restore"）；
- 洞穴（桩长度）必须全零；便签 `0x1468000` 起 `0x400` 必须全零；
- 桩里的比较常量低 16 位必须与缓冲 tag 低 16 位一致（防 B52"装错桩"重演）；
- 写后回读一致。

看到 `换指针次数=4`（或 ≥1）且第 2 页出现两个元素，即复现成功。

### 3.5 回滚

```powershell
python ram\probe_e7.py restore     # 还原补丁点、清洞穴、清便签（不动缓冲区）
```

- 更彻底的"回滚"= **重启 im.elf**：进程一死，桩、洞穴、缓冲区全部消失，机身零残留。
- 全程**没有任何持久化写入**；`/usr` 与 `/tmp` 均未触碰（`/tmp` 是 eMMC，见 B29，所以一律不写）。

### 3.6 为什么是"记录层"而不是"页面类层"

A7C 的取景页装配链：`视图 id → 读对应槽记录 → 按控件类型建实例`。
第 2 页的视图 id 是 `0xF7F44F5A`，读槽 `0x2A`；槽里所有"母版"的记录都会被建出来，
**元素 id 决定构造哪个控件对象、用哪个 vtable**。
所以改元素 id = 换控件类型，而**不用改页面类、不用改模式门控**（s01 结论 1）。

---

## 4. 机制模型（A7C 与 A7R3A 的本质差异）

| 维度 | A7R3A（上游） | A7C 2.03（本机实测） |
|---|---|---|
| 版式来源 | `viewStlrec.uxc` 槽表 | 同格式，85 槽，`base=0xC0` |
| 页与槽 | 有独立水平仪槽/直方图槽 | 页 2→槽 `0x2A`（histo+common），页 3→槽 `0x29`（lvl+lvlmatch） |
| 页面选择 | `UserGetLayoutMode` 决定档位 | **该函数 0 调用点**，改档位路径不存在 |
| 母版选择 | `getLayoutMasterWidgetID` | 虚派发，**直接调用 0 处**，改不了 |
| 控件集合 | 按记录里的控件建 | **由视图 id 决定的类型表**建，记录元素只给参数（A-13） |
| 元素→对象 | 按元素 id 查分派表 | 同：`0x1AE89A` 附近分派，`0x94C9CEA8→0x4FF92C`、`0x70B9EA19→0x4FF830`、`0x4D3782C6→0x4FED80` |
| 姿态数据 | 面板每帧写字段 | 同机制（mode 4 面板 / DigitalLevel 流），但**第 2 页没有这个写入循环** |
| 结论 | 三钩子可搬 | **只有"改记录元素 id"可搬**；档位/路由/驱动三条全断 |

### 水平仪"静态"的原因（已闭环）

1. 元素对象**确实被构造**（B62：直方图元素在水平仪页也被构造，反之亦然）；
2. 姿态字段由 **mode 4 面板逐帧写入**（A-09），走 **DigitalLevel 流**（A-10），不是 OrientationRoll；
3. 第 2 页**不订阅**这条流；即便在构造点强行 `subscribe(1)`，也没有回调驱动（B63 实测）；
4. 在原生页 3 上直接改实例字段测过：**字段不变**（A-11）→ 说明写入是"每帧从数据源重算"，改一次没用；
5. 尝试注入 `startDigitalLevelNotify`（`0x11C1FC`）入口 → **三条路线全部失败**（B76/B77/B79/B80，见第 8 节）。

---

## 5. 关键地址与常量（本机 FW 2.03）

> 全部为 ET_DYN 链接期 vaddr；运行时地址 = **模块加载基址 + 该值**。基址每次开机都变（实测过 `0x6672000`、`0x646d000`、`0x64f3000`），**禁止写死**。

### 5.1 libObj.so（21,285,392 B，SHA `A05B335EF505CC830D1F7FBEAD792ECA4E77DBDB4E642D2225BD9983201DDFA8`）

| 名称 | vaddr / 值 | 备注 |
|---|---|---|
| `RecordPtr::getResID`（真函数） | `0x00861121`（Thumb 入口 `0x00861120`） | 4 B 原码 `b0b500af` |
| 其 GOT 槽 | `0x013d2f90` | 21 个调用点 |
| 其 PLT 桩 | `0x00107e0c` | — |
| "按 id 取记录" 函数 | `0x00610648` | 桩挂点调的就是它 |
| **桩挂点（S01 用）** | `0x5E979A` | 原码 `26f055ff` = `bl 0x610648` |
| 洞穴（.text 零填充） | `0x11919D2`，长 16,258 B | 距挂点 `b.w` ±16 MB 内 |
| 便签（.bss 零区） | `0x1468000`，`0x400` | 计数/末次句柄 |
| 缓冲区（.text 零区，切页稳定） | `0x1192A00` | **必须用这里**（B73） |
| `startDigitalLevelNotify` | `0x11C1FC`（8 B `f0b583b000af1148`） | 入口注入已判死 |
| `startOrientationRollNotify` | `0x11C0D0` | 同上 |
| `stopDigitalLevelNotify` | `0x11C245` | — |
| `.text` | `0x10FD10` / `0xD37DDC`（file==vaddr） | 无零区可放桩 |
| `.rodata` | `0xE47AF8` / `0x396389` | — |
| `.data` | `0x13DCD70` / `0x77710` | — |
| `.bss` | `0x1454480` / `0x3FAA4`（静态末 `0x1493F24`） | 尾部被切页 memset 且不可执行 |

### 5.2 viewUnified2.so（13,605,332 B，SHA `236532D4434CEAF5B575ACA284FBDCA99C8BB4CF2EEA638C3F2064FEB3182D77`）

| 名称 | vaddr | 备注 |
|---|---|---|
| `ViewStlrecToInstance` | `0x24F560` | case 分派 `0x24F5EE` |
| 元素→构造 分派点 | `0x1AE89A` 附近 | `0x1AE886`/`0x1AE89A`/`0x1AE978`/`0x1AE824` |
| `0x94C9CEA8`（lvl）构造 | case `0x1AEDC8` → `0x4FF92C` | 24 B 对象 + vtable |
| `0x70B9EA19`（histo）构造 | case `0x1AED6C` → `0x4FF830` | 同上结构 |
| `0x4D3782C6`（lvlmatch）构造 | case `0x1AEB00` → `0x4FED80` | 同上结构 |
| 基类构造 / 分配 | `0x4FEBAC` / `0x183434` | `movs r0,#0x18` |
| `getLayoutMasterWidgetID`（libObj 内） | `0x005eece7` | 0 直接调用，走虚派发 |
| `LkmLayoutModeMngrIF::GetLayoutMode` | `0x0055739d` | 0 调用点 |

### 5.3 viewStlrec.uxc（34,512 B，SHA `0B37B98F7EFE69A67AC7F1FECDDA15810A3827F473117864A126FA482785A488`）

| 项 | 值 |
|---|---|
| 槽数 / 表基址 | 85 / `0xC0` |
| 槽 `0x28` | `0x232C..0x2E10`（2788 B）只有 `common 0xED8B542C` |
| 槽 `0x29`（页 3 水平仪） | `0x2E10..0x38F8`（2792 B）：`lvl 0x94C9CEA8 @0x301B`、`lvlmatch 0x4D3782C6 @0x3238`，**无 histo** |
| 槽 `0x2A`（页 2 直方图） | `0x38F8..0x444C`（2892 B）：`histo 0x70B9EA19 @0x3B07`、`common 0xED8B542C @0x3D24`，**无 lvl** |
| 页 2 视图 id / 记录 tag | `0xF7F44F5A` / `0x7E00802A` |
| 页 3 视图 id / 记录 tag | `0x6A5E4C4C` / `0x7E008029` |
| 版式 res id | `0x0200802A`（页 2）/ `0x02008029`（页 3） |

### 5.4 上游（A7R3A）对照常量（**不要在本机直接用**）

`LIBOBJ_GET_RESID_GOT 0x0121a5c0`、`LIBOBJ_REC_DTOR_GOT`、`VU2_LEVEL_ROUTE_SLOT 0x008602d4`、
`VU2_GET_LAYOUT_MODE_GOT 0x008cd0fc`、`VU2_GATE1_CALL_RET 0x001ae78c`、
`RES_ID_LEVEL_OUTER 0x02008029`、`WID_HISTOGRAM 0xc96d8ddc`、`WID_NEW_MASTER 0xd1153927`、
`WID_ROOT_MASTER 0x984516c0`。

`prism-research`（A7C **2.00**，SHA 与本机 2.03 不同，偏移不可迁移）：`set_root 0x7fa2e0`、
`refresh 0x7fa718`、`open_item 0x7facdc`、`MLV2_MENU_REFRESH_OFF=vu2+0x7fada8`。

---

## 6. 验证记录索引（V / H / E）

| 编号 | 结论 |
|---|---|
| V01 | 只读核对：GOT 槽路线在 A7C 成立 |
| V02 | 三页 mode 编号 + mode→版面 id 映射（mode 4 = 页 3 水平仪页） |
| V03 | 页 3 视图只有 1 个可渲染槽；把页 2 的视图 id 换成页 3 → 活水平仪出现、直方图消失 |
| V04 | A7C 的水平仪**不是** `GEN_IconLevelBar`，是 `PAS_IconLevelBarAndSetting` 系 |
| V05 | call_sites 假零修复；定性纠错 |
| V06 | mode 5 订阅补丁无效 |
| V09 | 驱动不在 vu2 的 ViewStlrec，也不在 notify 开关 |
| V10 | **视图 id 同时决定"读哪块记录"和"建哪类控件"** |
| V11 | E1 与 B55 是同一实验，无新信息 |
| V12 | 母版里有"参与渲染"标志位（后被 E3 否定） |
| V13 | cast 计数桩首测 = 0，探针设计缺陷，不可当"控件没建" |
| H1 | "找天生双显页"假说 → **否证** |
| E3 / E3-2 | 页 3 记录塞直方图 → **不渲染**（缓冲干净后复测，结论成立） |

---

## 7. Bug 台账索引（`docs/KNOWN_BUGS.md`，1510 行，只增不删）

按主题分组（编号对应该文件章节）：

**流程/工具类**：B04、B05、B06、B08、B12、B13、B15（八进制转义，P0）、B16（busybox `xxd` 30 B 限制）、
B20、B26、B27、B29、B30、B31、B32、B37、B39、B40（200 字符命令上限）、B64（BL 偏移符号扩展）、B71。

**概念误判/自纠**：B07（`hsqs` 不是 squashfs）、B09、B11、B17、B21、B23、B24、B33、B34、B36、
B42、B45、B50、B52、B66/勘误、B69（**重大方法论错误**）、B70、A-05、A-07、V11、V13。

**真机崩溃（有现象有定位）**：B43、B46、B47、B65、B67、B68、B76、B77、**B79**、**B80**。

**有效实验（结论可引用）**：B41、B44、B48、B49、B51、B53、B54、**B55（突破）**、B56、B57、B58、
B59、B60、B61、B62、B63、B74（**决定性**：页 3 封死）、B75、E3-2、
以及 **S01（成功）**、A-12、A-13。

最新三条（本包截止时）：

- **B79**：4 B `bl` 改写入口 → `lr` 被改成 `0x11C200`，桩重放 `push {…lr}` 把错 lr 存栈，函数尾 `pop {…pc}` 弹回指令中间 → 死循环 → 栈溢出崩。
- **B80**：8 B 绝对跳板（`ldr r3,[pc,#0]; bx r3`，不改 lr）+ 48 B 桩放 `.bss` 尾 → 切页仍崩；判定 `.bss` 尾部在本进程 **NX（不可执行）**。
- **A-13**：控件不是按"记录里的 40 个控件"建的，而是按"视图 id → 控件类型列表"建的 → 记录层加直方图到页 3 是硬墙。

---

## 8. 已证伪 / 勿重试清单（重要，避免重复踩坑）

**记录/版式层**

1. 整份换记录（tag=0 或 tag=0x29）→ 空白 / 崩溃（B41、B42、B44、B46）。
2. 追加控件到记录尾部 → 切页崩（B43、B47）。
3. 页 3（水平仪页）记录塞直方图元素 → 不渲染（B59、B60、B74、E3-2）。
4. 页 2 记录加第三个元素（`0x4D3782C6`）→ 水平仪仍不动（B75）。`0x4D3782C6` 在页 2 不渲染（B57）。
5. 改 8 B 版式 id（`0x29→0x2A`）→ 崩溃（B33、B38、E5）。
6. 页 3 想"补直方图" → 视图 id 硬绑定 → **硬墙**（A-13，B74）。

**代码/入口层**

7. `getResID` 探针 → 窗口内 0 调用（B17）；`this` 是每帧小对象（B21）。
8. 版式 id 是代码常量，不是记录字段（B23）。
9. `getLayoutMasterWidgetID` route hook → 切页零调用（V09、A-12 对应物是虚派发）。
10. `PAS_WaterLeveling::cast` / `UserGetLayoutMode` / `LkmLayoutModeMngrIF::GetLayoutMode` → 0 直接调用。
11. **ctor 入口探针**（直方图/水平仪 ctor）→ `ldr r4,[pc,#0x14]` 与 `add r4,pc` 必须同址成对，搬进跳板语义必断（B76、B77）。
12. **4 B `bl` 覆盖入口** → 改写 lr → 死循环（B79）。
13. **8 B 跳板 + `.bss` 桩** → `.bss` 尾 NX，`bx` 过去 SIGSEGV（B80）。
    ⇒ **本机没有安全桩位**（`.text` 无零区、`.bss` 尾不可执行），**"注入订阅入口驱动水平仪"整条路线判死**。
14. `prism-research` 的 2.00 偏移迁移 → SHA 不匹配，不可用；QEMU 需完整镜像，本地跑不起来。

**连接层**

15. 先起服务再清残留 → 服务模式状态被吃掉（B30）；每个 jiritsu 工具退出后相机落 `0994`（B31）。
16. 杀全部 server → USB 重新枚举、短暂"no devices"（多等 `0D29` 复现即可）。
17. 长命令（>200 字符）被服务端静默丢弃（B40）；整读 maps（842 行）把会话读死（B39）；高频读 `/proc/pid/mem` 打死 Senser 通道（B37）。

---

## 9. 上游对照与"能搬/不能搬"

| 上游 | 位置 | 能搬的 | 不能搬的 |
|---|---|---|---|
| A7R3A-expanded-menu（`a7r3_dual_hud.c`） | `ref/_up/.../modules/a7r3_dual_hud.c` | **"改一条记录元素 id 让同页出现两个元素"** 的思路（S01 落地） | 4 个钩子：`getResID`、记录 dtor、level route（`vu2+0x862d4`）、`getLayoutMode`（`vu2+0x8cd0fc`）、`getLayoutMasterWidgetID` —— A7C 全部 0 调用点或虚派发 |
| m3_readmes（`src_m3_dualhud.c`） | `ref/_up/m3_readmes/src_m3_dualhud.c` | Gate1 白名单/校准采样的**方法** | 具体偏移（M3 固件不同） |
| sony-a7c-menu-touch-2.03 | `D:\fw203\touch_probe` | 通道/会话/客户端写法（`zve10_terminal_client.py`，session 写死、指令秒回） | 桩放 `.so` `.text` 的做法（本机无 `.so` 加载器） |
| prism-research / bionz-x-research | `ref/_up/...` | **"运行时主动触发布局重排"** 的存在性；mlv2 菜单 Mods 框架方法 | A7C 2.00 的具体偏移；且其重排是**菜单链**，不作用于取景控件；不含取景双显证据 |

---

## 10. 工具与脚本（每个一句话）

**注入驱动 `ram/`**

- `probe_e7.py` —— **最终可用版**：`stage --variant dual|…` / `install` / `status` / `restore`，桩=换记录指针。
- `ground.py` —— 现读 pid / libObj 基址 / vu2 基址 / maps 段权限（每次上机第一步）。
- `ram_dualhud.py` —— 早期主驱动（`plan/status/probe/patch/restore`），plan 可离线预演地址。
- `patch_layout_id.py` —— 8 B 版式 id 替换（B33 崩溃，仅存档）。
- `patch_bytes.py` / `patch_lit.py` —— 等长字节改写/字面量改写辅助。
- `probe_*.py` —— 各次探针驱动（ctor、notify、gate、route、timer、hcast、lvl、lmode、subscribe…），多数对应已判死的路线，留作证据。
- `build*.py` —— 汇编 + 占位替换 + 自检（`asm_check` 反汇编回验）。
- `scan_record.py` / `scan_blob.py` / `find_dispmode.py` / `poll_mode.py` —— 记录语法扫描、blob 扫描、mode 轮询。

**分析 `tools/`**（全部只读，对真实固件跑过）

`uxc.py`（槽总览）、`uxc_clone.py`（槽明细/克隆）、`parse_record.py`、`record_diff.py`（记录级 diff）、
`pltscan.py`（PLT 调用图，B08 修正后）、`direct_calls.py`、`refs_to.py`、`ptr_refs.py`、`rtti_vtable.py`、
`vtable_dump.py`、`find_slots.py`、`gotslot.py`、`symcast.py`、`relrange.py`、`scan_rx_zeros.py`、
`scan_rw_zeros.py`（桩位/便签选址）、`mk_slot*.py`（各载荷生成器）、`diff_ctrls.py`、`widget_diff.py`、
`slot_sets.py`、`tail_align.py`、`cmp_level_ctrl.py`、`callers.py`、`scan_calls.py`、`scan_mode4.py`。

**上机 `host/`**

- `reconnect_and_serve.ps1` —— 等 `0D29` →（可选 pre-reset）→ 起服务 → 读 pid；`-SkipReset` 跳过 reset。
- `auto_recover.ps1` —— 崩溃后轮询检测相机回来并自动重连。
- `cam_poll_any.ps1` / `cam_poll_0d29.ps1` —— 轮询 USB 状态。
- `cam_alert.ps1` / `notify.ps1` —— 任务栏/提示提醒（"相机回来了，请半按快门"）。
- `auto_serve_watch.ps1` —— 服务存活监视。

---

## 11. 上机流程与连接坑（血泪版）

1. **USB PID 语义**：`0D29` 大容量存储（**可起服务**）；`0994` 仅 HID（**需半按快门**切 `0D29`）；`0336` 服务模式；无 = 离线。
2. **崩溃后**：相机黑屏/掉线 → **拔电池冷启**；冷启后要等 `0D29` 重现再起服务。
3. **会话目录**必须新/空，否则 `session directory must be new or empty`。
4. **机身 workspace 残留** → `Existing loader workspace: inspect it before starting; no overwrite`；
   只能在 `0D29` 阶段 `zve10_loader_workspace.py reset --firmware 2.03 --confirm-cold-boot` 清（脚本已内置 pre-reset）。
5. **双 server 抢 USB** → 只留一个 `zve10_terminal_server` 进程；但**全杀会让 USB 重新枚举**。
6. `/tmp/jiritsu` 在 eMMC（不是 tmpfs），冷启不清（B29）→ 所以**任何东西都不写 `/tmp`**。
7. 每次重启：**pid 变、基址变、桩全消失** → 重新 `ground.py` 现读，再 stage/install。

---

## 12. 风险与回滚（写给"要不要动真机"的人）

| 风险 | 概率/后果 | 缓解 |
|---|---|---|
| 切页崩溃（`im.elf` 段错误） | 中；黑屏、掉 USB | 拔电池冷启即恢复；无持久写入 |
| 写错地址打坏活数据 | 低（有守卫） | install 校验补丁点/洞穴/便签/桩-tag；写后回读；restore 可还原 |
| 写 `.bss` 尾导致切页被清 | 已发生（B73） | 改用 `.text` 零区 `0x1192A00` |
| 打坏固件分区 | **零** | 全流程不 mount、不写 `/usr`、不 flash |
| 相机变砖 | **零**（在内存注入前提下） | 内存随进程死亡消失；固件分区只读 |

**恢复演练（已做过的）**：装桩 → 切页崩 → 拔电池 → 冷启 → `0D29` 重现 → 重连 → `status` 显示补丁点"原样"、计数 0 ⇒ 证明"重启即清"。

---

## 13. 未解决问题（诚实清单）

1. **水平仪不随倾斜变化**：姿态数据链（mode 4 / DigitalLevel 流）未接入第 2 页；入口注入在本机无安全桩位（B80 结论）。
2. 页 3 加直方图：**硬墙**（视图 id → 控件类型表，A-13）。
3. 页 2 的"更新循环"入口未定位（若存在，是本约束下唯一可能的下一步）。
4. EVF 四页细节未逐页枚举（用户观测过"全清页/只有直方图页"两种）。
5. `0xA7394CC3` 语义未确认。
6. `prism-research` 最新仓库多次 clone 失败（网络），只读到 E9203/E9318 两篇。

---

## 14. 校验记录与文件指纹

### 14.1 S01 载荷逐字节校验（本包生成时重跑）

```
$ python tools/record_diff.py --uxc fw/viewStlrec.uxc --slot 0x2a --patched out/slot2a_dual.bin
原记录 off=0x38f8 len=2892
补丁记录 len=2896  → 长度相等（去掉 4 B tag 后 2892）
```

```
$ python _tmp_diff.py     # 逐字节 diff：tag 后 2892 B 对原件 2892 B
patched file len 2896  head 2a80007e
body len 2892
diff count vs orig: 4
  rec+0x042C (idx 267): 2C -> A8
  rec+0x042D (idx 267): 54 -> CE
  rec+0x042E (idx 267): 8B -> C9
  rec+0x042F (idx 267): ED -> 94
```

⇒ **整个记录只有 4 个字节不同**，与 S01 文档一致。

### 14.2 固件指纹（完整表见 `fw/SHA256.txt`）

| 文件 | 大小 | SHA-256 |
|---|---|---|
| `libObj.so` | 21,285,392 | `A05B335EF505CC830D1F7FBEAD792ECA4E77DBDB4E642D2225BD9983201DDFA8` |
| `viewUnified2.so` | 13,605,332 | `236532D4434CEAF5B575ACA284FBDCA99C8BB4CF2EEA638C3F2064FEB3182D77` |
| `viewStlrec.uxc` | 34,512 | `0B37B98F7EFE69A67AC7F1FECDDA15810A3827F473117864A126FA482785A488` |
| `im.elf` | 23,240 | `ED01C9B3896FEBBE44E06BC82DDBE0E989AD58DA82DA9A7FC8C77A68B4DA6CAB` |

> 以上任一 SHA 不匹配，本包所有偏移都**不保证**适用。

### 14.3 环境

- 主机：Windows 11，PowerShell 7.6.4，Python 3（系统 python）
- 工具链：`zv-e10-toolkit-main\linux`（host 侧 `zve10_terminal_server.py`，driver libusb，backend jiritsu）
- 相机：ILCE-7C，FW 2.03，USB 走 libusb

---

## 15. 一句话总结

**在 A7C 2.03 上，"直方图页同时画水平仪"是可行的——只改版式记录里 4 个字节（`0xED8B542C → 0x94C9CEA8`），
内存注入即生效、不崩、重启自清；"水平仪随倾斜动"不可行——驱动链在页面面板里，
而本机没有可执行的桩位去接管它。** 这就是当前工程的上限与边界。
