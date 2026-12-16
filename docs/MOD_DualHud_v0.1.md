# DualHud.mod —— A7C（ILCE-7C FW 2.03）双显模块 v0.1

## 一句话

把「直方图 + 水平仪同屏」从「每次开机 RAM 注入」改成 **SD 卡 `mods/` 里的 SMOD 模块**，开机由 core 自动加载、自动按当次库基址重定位。机身一个字节都不写。

产物：`build\DualHud.mod`，**3864 B**，sha256 `6bd3c15dc4acf2d5cdcfbcb2bf331d9905fe0b25849239cf102c931173eb6ebc`（每次重建会变，以构建输出为准）。

## 已构建并自检通过

| 检查项 | 结果 |
|---|---|
| SMOD v2 容器结构 + FNV | `smod.validate_payload` 通过（name `Dual HUD 2.03`，code 3620 B，2 hooks，5 relocs） |
| 钩子原厂字节 | 与 `fw\libObj.so` / `fw\viewUnified2.so` 逐字节一致 |
| 跳板落点 | capstone 在**真实链接地址**上反汇编验证，取字位置 = `target+fixup` |
| 重定位仿真 | 两组不同基址下，5 个槽全部落回各自库映射内 |
| 载荷结构 | 重解析 OK：41 个 widget、偏移单调、末块 `+4=0xD1153927`、尾段 321 B 不变 |
| on() 返回值 | `movs r0,#3`（core 判据 `r0 & 3 != 0`，否则加载即被 mod_off） |

## 机制（每一环都有出处）

| 环节 | 做法 | 依据 |
|---|---|---|
| 容器 | SMOD v2：68 B 头 + 40 B×hook + code + RLC1 | `a7c-adapter/smod.py`、可跑的 `MenuTouchFull.mod` |
| 链接区间 | libObj `0x05D00000..0x07190000`、vu2 `0x155E6000..0x16385000` | 本机 5 个可用 .mod 的 RLC1 实测继承 |
| 重定位 | 5 个 pool 槽登记 `(lib<<24\|code_off)`，值放**链接地址**；代码指针额外 `\|1`（Thumb 位，否则 `blx` 切 ARM 态直接崩） | `MT2MOD.md`、`build_smod_touch_reloc.py` |
| 记录结构 | `RecordPtr` = 4 B tag + 记录体；tag `0x7E008029`；记录头 `+0x18`=widget 表、`+0x1C`=w_end、`+0x20`=r_len；表首 1 B 计数 + N×u16 偏移 | 上游 `gen_dual_hud_payload.py` + 本项目实测（`live[4:]` 与 uxc 记录逐字节相同） |
| 载荷 | 从页 2 记录克隆 60 B 母版块（`+4 == 0xD1073927`）→ 改 id 为 `0xD1153927` → 追加到页 3 widget 表末尾 → 重排偏移、同步 `+0x1C/+0x20/+0x24` | 上游同款算法；A7C 上 2785 → 2847（+62：块 60 + 表项 2） |
| 钩子 H0 | `libObj+0x5E979A`（页 3 记录构造后 12 B）→ 重放 `bl Ctor` / `add r1` / `add r0`，可在 `[r0]` 换记录指针 | 本项目 A-28/A-29 实测（`[r0]` 就是记录指针，随开机变） |
| 钩子 H1 | `vu2+0x1B5FC8`（`(mode!=5)` 三指令）→ 重放/改写 r1，可强制 `setHistogram` 的布尔 | 本项目 A-23；H1 之后 12 B 正好在函数边界，回跳 `0x1B5FD4` 只走原有 `b` 指令 |
| 开关 | 便签 `libObj+0x1468C00`，flags 可从主机改 | bss 尾，可写、在链接区间内、可重定位 |

## 改动清单（只有两条）

1. **SD 卡** `mods\DualHud.mod`：新增一个文件（约 3.8 KB）。
2. **运行时内存**：core 加载模块时把两个钩子点各 12 B 换成跳板；`on()` 把 2852 B 载荷写进 `libObj+0x1468000`（bss 尾）。

不写：系统分区、bootloader、kernel、bootin.elf、launch_shell.elf、im.elf、init、preload。不改任何加载器符号。

## 风险

| 风险 | 触发条件 | 后果 | 兜底 |
|---|---|---|---|
| 模块加载后 on 失败 | 载荷区/bss 未映射 | core 自动 mod_off，钩子不生效 | on() 先写 magic 再读回，不一致就返回 0 |
| 进页 3 崩 | 多了 0xD1153927 母版导致布局解析异常 | DISP 切页 3 时崩/重启 | flags 默认 **0**（换指针关闭），首轮不会走这条路 |
| 钩子误伤其他页 | H0 对每一页都会调用 | 只计数、只有 id 命中才动作 | 已按 `0x02008029` 精确过滤 |
| 相机不认模块 | 容器/重定位有偏差 | MENU→Mods 里是禁用态，UI 正常 | 删掉 SD 上那个文件即恢复 |

**回滚**：从 SD 卡 `mods\` 删掉 `DualHud.mod` → 拔电池冷启。内存里的钩子、载荷、便签全部随断电消失（N-01），原生行为一字不差。

## 首轮测试协议（不动机身，只在卡上加/删文件）

第 0 步 装卡：把 `DualHud.mod` 放进 SD 卡 `mods\`（和 MenuTouchFull.mod 同目录），安全弹出、开机等 10 秒。

第 1 步 看它有没有被接受
- MENU → Mods：列表里应出现 **Dual HUD 2.03**，且是启用态
- 若显示禁用/点了没反应：`mod_loader.log` 里会 `mod_on` 紧跟 `mod_off` → 说明 on() 返回 0（载荷区写不进），模块自动卸了，**此时相机行为与原生完全一致，安全**

第 2 步 验管道（不改外观）
```
python tools\modctl.py status
python tools\modctl.py hooks
```
期望：`magic=0x44554844`、`钩子调用次数` 随手进菜单往上涨、`hooks` 两行都显示「已挂跳板」。
- 这一步行不通就停，别再往下测。

第 3 步 逐个开功能（无需重装，改 4 字节即可）
```
python tools\modctl.py flags 4     # 强制 setHistogram 参数 0
```
进 DISP 页 3，看直方图是否出现；再 `flags 8` 对比。
- 每次只改这一处，观察完再改。

第 4 步 换指针（母版路线）
```
python tools\modctl.py flags 1     # 只换记录指针
python tools\modctl.py flags 5     # 换指针 + 门控强制 0
```
`status` 里 `换指针命中` 会涨，说明页 3 真的吃到了带 `0xD1153927` 的记录。

## 本轮构建期的坑（都已在生成器里加断言）

| 编号 | 现象 | 真因 | 修法 |
|---|---|---|---|
| M-01 | `push {r4,r5,r6,lr}` 只有 2 B | 16 位 push 能装下 4 个寄存器 | 改成顺序汇编 + 延迟解析偏移，不再按固定地址硬算 |
| M-02 | `add.w r1, pc, #imm` keystone 报非法操作数 | Thumb 无此编码 | 改 16 位 `add r1, pc, #N`（PC 需 4 对齐） |
| M-03 | 预留 2 B 却写 4 B，把下一条 `mov r4,r0` 抹掉，`str r2,[r4]` 写野指针 | 预留长度与指令长度不一致 | 预留 4 B + 反汇编回验 |
| M-04 | 跳板落点算错 4 B（`dff800f0` 应为 `dff804f0`） | target%4==2 时 `Align4(A+4)=A+2`，imm 必须 4 | 构建期用 capstone 在真实地址反汇编，断言「取字位置 == target+fixup」 |
| M-05 | 重定位仿真误报越界 | 便签/载荷在 bss（超出文件长度但在 RW 段内） | 判据改成 `off < ref_hi-ref_lo`，并标注 file/bss |

## 还没解决的那一环

页 3 记录里**本来就有**直方图母版 `0xD1073927`（子元素 `0x70B9EA19`），所以「同屏」缺的可能不是母版，而是**widget→母版的归属路由**（上游第 3 个钩子：`直方图 → 新母版`、`新母版 → 根母版`）。A7C 上这个路由函数还没定位。

所以第 3/4 步的观察结果决定下一步：
- 若 `flags 4` 就让直方图出现 → 只差门控，`0xD1153927` 那套可以不要；
- 若出现但空白 → 母版在、数据在，缺路由；
- 若什么都没变 → 路由 + 母版都要，那就去找 A7C 的 `getLayoutMasterWidgetID` 那一族。