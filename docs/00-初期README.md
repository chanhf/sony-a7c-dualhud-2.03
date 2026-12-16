# A7C 双显移植项目（从 A7R3A dual_hud 迁到 ILCE-7C / FW 2.03）

目标：把 A7R3A 的「水平仪 + 直方图同屏」（dual_hud）搬到 A7C 上。

本目录是在 **真实取到的 A7C 2.03 固件二进制** 和 **A7R3A 上游源码** 两侧做的对照与移植工程，
不是纸面方案。

## 结论先说

1. **版式资源层可以直接搬。** A7C 的 `/usr/share/app/viewStlrec.uxc` 与 A7R3A 同格式
   （`uxc\x07` + 槽目录 + 定长 widget 表），A7C 有 85 个版式槽，其中 0x29 / 0x2a 与 A7R3A
   的水平 / 直方图版式同构，`0xd1xx3927` 这一族「版式 master」控件 id 命名空间也一样。
   已生成两份候选 payload：slot 0x29 补丁 **2847 B**、slot 0x2a 补丁 **2954 B**
   （A7R3A 原版是 2380 B，量级吻合）。
2. **三处打点只有一处能 1:1 复用。** A7C 的 `libra::RecordPtr::getResID` 存在且有 21 个 PLT
   调用点，GOT 槽 `0x013d2f90` 已定位；但 A7R3A 依赖的 `UserGetLayoutMode` 与
   `getLayoutMasterWidgetID` 在 A7C 里**没有任何调用点、没有指针引用**——A7C 的版式装配走
   `ux::wgtlay::LayoutConverter` 这套新框架，A7R3A 的「改档位 + 改路由」两个槽搬不过来。
3. **所以移植策略改成「只改资源，不动档位」。** 直接把补丁后的版式记录塞进现有档位对应的
   资源 id，不强制第 5 档；路由问题优先用「克隆时复用已存在的 master id」绕开，实在绕不开
   再做第二处打点（需要真机探针定位）。

## 目录

```
a7c-dualhud/
├─ fw/            A7C 2.03 真实文件（libObj.so / viewUnified2.so / viewStlrec.uxc / im.elf）
├─ docs/
│  ├─ 01-对照-A7R3A双显与A7C.md      机制逐项对照（本项目的核心文档）
│  ├─ 02-证据-A7C二进制与版式资源.md  全部实测数据与复现命令
│  ├─ 03-移植方案与验证计划.md        打点设计、探针、上线顺序、风险
│  ├─ 04-RAM注入验证.md              注入通道、探针、等长改写
│  ├─ 05-分步计划与崩溃分析.md       **动手前的清单**：S0–S5 每步的判定与回退 + C1–C14 崩溃面
│  ├─ 06-真机会话与方案B.md          真机实测基址、放弃钩子的理由、按内容扫记录的做法
│  └─ KNOWN_BUGS.md                  BUG 台账（每次 bug 一条，只增不删）
├─ tools/         只读分析工具（已在本机对真实固件跑通）+ 汇编自检 asm_check.py
├─ ram/           RAM 注入验证驱动（照 sony-a7c-menu-touch-2.03 的通道）
├─ src/           探针 assembly（probe_getresid.S）与常驻 hook 源码（A7C 版）
├─ offsets/       a7c-203.json：已确认 / 待确认的偏移与常量
├─ out/           生成物：候选 payload
└─ build/         交叉编译与 ABI 检查脚本
```

## 快速上手

分析（只读，随时可跑）：

```powershell
cd D:\fw203\level_histo\a7c-dualhud\tools
python uxc.py ..\fw\viewStlrec.uxc                  # 版式槽总览
python uxc_clone.py --uxc ..\fw\viewStlrec.uxc --show  # 0x29 / 0x2a 控件明细
python pltscan.py --elf ..\fw\libObj.so            # PLT 调用图
```

生成 payload：

```powershell
python uxc_clone.py --uxc ..\fw\viewStlrec.uxc --level-slot 0x29 --hist-slot 0x2a --emit ..\out\dual_hud_slot29.bin
python uxc_clone.py --uxc ..\fw\viewStlrec.uxc --level-slot 0x29 --hist-slot 0x2a --inplace --emit ..\out\record_0x29_inplace.bin
```

RAM 注入验证（相机连上后可跑，详见 `docs/04`、`docs/05`）：

```powershell
python ram\build.py                                    # 汇编探针 + 五项自检，不碰相机
python ram\ram_dualhud.py plan --libobj-base 0x63BCD00  # 离线预演：地址、字节、跳距
python ram\ram_dualhud.py status                       # 只读：pid、基址、入口字节、段权限
python ram\ram_dualhud.py probe                        # 写内存①：探针（先通知）
python ram\ram_dualhud.py patch 0x29 --yes             # 写内存②：等长改写（先通知）
python ram\ram_dualhud.py restore 0x29                 # 回退
```

离线核对补丁内容（不碰相机）：

```powershell
python tools\record_diff.py --uxc fw\viewStlrec.uxc --slot 0x29 --patched out\record_0x29_inplace.bin
```

编译（本机未装交叉编译器，见 `build/fetch_toolchain.ps1`）：

```powershell
build\build.ps1
```

## 固件来源（可复现）

`D:\fw203\fw.cab` → `expand` 解出 `FirmwareData_ILCE7CV203.dat`（363 MB）→ `fwtool.py`
（ma1co，commit 72fbdd15，支持 `CXD90045` 加密器）解包 → `nflasha15` ext2 → 取文件。
完整命令见 `docs/02`。

> 注：`fw.cab` 里那个 `hsqs` 只是加密数据里的巧合，别当 squashfs 用；`dat` 是加密容器，
> 必须走 fwtool 才能出文件。

## 文档索引（补充）

- `docs/08-版式ID硬编码与真机会话状态.md` —— 版式 id 是代码常量这一关键结论
- `docs/09-换靶子-常量方案.md` —— 0x29/0x2a 槽关系、E1/E2 两个实验、离线自检

## 脚本（补充）

```bat
python ram\patch_layout_id.py offline   :: 不开相机自检
python ram\patch_layout_id.py verify    :: 上机只读核对
python ram\patch_layout_id.py apply     :: 写 8 字节（0x29 -> 0x2a）
python ram\patch_layout_id.py restore   :: 回滚
```
