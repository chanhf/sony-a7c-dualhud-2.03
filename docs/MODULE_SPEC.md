# 本项目模块制作说明（SMOD v2 / A7C FW 2.03）

> 这份是本项目自己的规范。`MT2MOD.md`／`mt2mod.py` 解决的是**把已有的 RAM payload 搬家**（A. movw/movt、B. 数据区指针、C. adr 种子 + 覆盖函数入口 + 可选 replay），
> 我们造的是**新写的 Thumb 代码 + 静态载荷 + 函数中段钩子**。容器常量和 RLC1 机制可以借，语义不能照抄。

---

## 1. 我们要造的东西长什么样

| 维度 | mt2mod 的模型 | 本项目的模型 |
|---|---|---|
| 代码来源 | 既有 payload（别人的 .bin） | 我们用 keystone 现写 |
| 钩子位置 | 函数**入口**（整段覆盖） | 函数**中段**（精确到指令边界） |
| 被打掉的指令 | 靠 `--replay` 手工重放 | 钩子内**逐条重放**后回跳 `target+patch_size` |
| 数据 | payload 自带数据区，需扫指针 | 无数据区；载荷是一段只读记录，靠 PC 相对取址 |
| 地址基准 | `maps` 实测基址 → 换算偏移 | 直接写"链接地址"，`maps` 完全不参与 |
| 开关 | 无 | 便签 flags（主机可改，无需重装） |

**所以：不要用 `--hook 地址:字节数:入口偏移` 那套语义来描述我们的钩子。** 我们的钩子没有"入口偏移"，只有"handler 代码偏移 + 重放清单 + 回跳地址"。

---

## 2. 容器字节布局（A7C FW2.03 实测值）

```
0x00  u32  magic      'SMOD' = 0x444F4D53
0x04  u32  version    必须 2
0x08  u32  flags      本项目只用 4(RELOC)；8 AUTO_ON / 16 ACTION / 32 SUBMENU 都不用
0x0C  byte[32] name   NUL 结尾、可打印、非空；NUL 之后必须全 0
0x2C  u32  code_size  ≤1MB，%4==0
0x30  u32  code FNV   fnv1a32(code)
0x34  u32  bss_size   本项目 0（要可写区就借库的 bss 尾，见 §5）
0x38  u32  on          Thumb 偏移（奇数），0 或 < code_size
0x3C  u32  off         同上（可与 on 同址，但入口必须能返回 r0&3!=0）
0x40  u32  hook_count ≤8
0x44  hook[40] × N
        +0x00 u32 target        链接地址；偶数；落在某库 [ref_lo, ref_hi-patch_size)
        +0x04 u8  patch_size    2..16，偶数；hook 之间不得重叠
        +0x05 u8  fixup         0xFF 或（偶数 且 fixup+4 ≤ patch_size）
        +0x06 u8[2] pad         必须 0
        +0x08 u8[16] original   原厂字节；patch_size 之后必须全 0
        +0x18 u8[16] template   跳板；patch_size 之后必须全 0
0x44+40N  code[code_size]
其后  RLC1:
        +0x00 u32 magic 'RLC1' = 0x31434C52
        +0x04 u16 nlib 1..8
        +0x06 u16 nrel ≤1024
        +0x08 lib[nlib] × 32B：ref_lo u32 / ref_hi u32 / name[24] ASCII 文件名
        其后  nrel × u32     = (lib_index << 24) | (code_off)，code_off %4==0 且不重复
        其后  u32            fnv1a32(整个 RLC1 段，含 magic)
文件长度必须正好到 RLC1 校验和，结尾不得有多余字节。
```

---

## 3. 链接地址（本项目最容易出错的一处）

- pool 槽里放的是 **`ref_lo + 库内文件偏移`**，不是运行时地址。core 载入时按 `实际基址 + (值 − ref_lo)` 重算，放运行时地址会**再叠一次基数**。
- **代码指针额外 `|1`**（Thumb 位）：`blx reg` / `bx reg` 拿到偶数会切 ARM 态，直接崩。数据指针不加位。
- `ref_lo/ref_hi` **必须从同固件"已经能跑"的 .mod 里继承**，不要在 `maps` 里量基址当 `ref_lo`——那只在同一次会话成立，而工具的自检用同一份错数据，永远自洽，装上去就是砖（`MT2MOD.md` 自己列的第一条硬伤）。
- 本项目实测区间：

| 库 | ref_lo | ref_hi | 备注 |
|---|---|---|---|
| libObj.so | 0x05D00000 | 0x07190000 | 文件 0x144CA10，之后是 bss，可作可写便签 |
| viewUnified2.so | 0x155E6000 | 0x16385000 | 文件 0xCF99D4 |

- 放便签/载荷时，判据是 `offset < ref_hi − ref_lo`，**不是** `< 文件长度`：`.bss` 的偏移本来就大于文件长度，但它确实在映射里可写（M-05）。

---

## 4. 跳板：两种形状，按 `target % 4` 选

`ldr.w pc,[pc,#imm]` 的基址是 `Align4(指令地址+4)`，**不是简单的 +4**。由此只有两种可用形状：

| target % 4 | template（12 B） | fixup | 落点 |
|---|---|---|---|
| 0 | `dff804f0` `00bf` `00bf` `<entry>` | 8 | Align4(A+4)=A+4，+4 → A+8 |
| 2 | `dff804f0` `00bf` `<entry>` `0000` | 6 | Align4(A+4)=A+2，+4 → A+6 |

两种都有实测先例：`MenuTouchFull.mod`（fixup 8）、`ScreenCal.mod`（fixup 6）。`mt2mod.py` 只支持 fixup 8 那一种，因为它只处理 4 对齐的入口——**我们的中段钩子会遇到 %4==2 的地址，必须自己算**。

**构建期铁律**：不要只验 imm 数值，要用 capstone 在**真实链接地址**上反汇编那 12 字节，断言 `((target+4)&~3) + imm == target + fixup`（M-04 就是这么漏掉的：0 写成 4，字面量落到指令中段）。

> ⚠️ 容器里 **fixup 是每条 hook 各自的字段**，但 `mt2mod.py` 的 `read_smod()` 只取 `hooks[0]` 的 fixup 和模板前段当全局默认。
> 我们的 DualHud.mod 有 6 和 8 两种，所以 **不要把 DualHud.mod 当 `--ref-from`** 去转别人的 payload——会被继承成 fixup=6 + 12 字节模板 `dff804f000bf`，套到 %4==0 的目标上就错位。要继承就拿 `MenuTouchFull.mod`（fixup 8）。

---

## 5. 中段钩子的重放契约（本项目核心，最不能省）

1. **patch 区必须整体落在完整指令边界上**，不能把一条指令切成两半。
   例：H0 打掉 12 B = `bl Ctor`(4) + `add r1`(4) + `add r0`(4)，三条完整；
   H1 打掉 12 B 正好到函数自然边界，后面那条 `b 0x1B5FD8` 没被打掉，所以回跳点就是它。
2. **被打掉的每次调用，重放目标必须与原厂逐字节一致**。B94 的教训：把 `bl 0x610648`（Ctor）写成 `0x611676`（另一个 getter），返回的对象类型完全不同，紧接着的拷贝构造读飞就崩。
3. **回跳地址 = target + patch_size**，且必须是原指令起点。
4. **重放结束时的寄存器状态必须等于"原厂执行完这几条"**。只允许动 caller-saved（r0–r3、r12、lr）；动了 r4–r11 必须 push/pop 恢复。
5. **栈保持 8 字节对齐**：`push` 奇数个寄存器要补一个，否则被调用的库函数里 `ldrd/vstm` 可能炸。

---

## 6. 新写代码的写法

| 要做的事 | 正确写法 | 不能写 |
|---|---|---|
| 取模块内自有数据 | `add rX, pc, #N`（N 为**绝对偏移**，keystone 语义；PC=Align4(addr+4)，N≤1020 且 %4==0） | `adr`/宽立即数拼地址 |
| 取外部库地址 | pool 槽 + `ldr.w rX,[pc,#imm]`（imm %4==0，0..4095） | `movw`+`movt`（RLC1 重定位不了指令立即数；这正是 mt2mod 要重写 A 类的原因） |
| 内部跳转 | 顺序汇编后统一解析（16 位 `b`/`bcond`，范围分别 ±2048/±256） | 手算地址再硬写，一改布局全错（M-01） |
| 入口 | `on()` 自检 + `movs r0,#3` 返回 | 裸 `bx lr`（返回值低两位为 0 → core 判失败，加载即 `mod_off`） |
| 失败处理 | 返回 0，让 core 自己卸载 | 返回 0 之前留下半个补丁 |

`on()` 里建议先做一次"写-读回环"再动别的（我们写 magic 到载荷区，读不回就 `return 0`）——这样映射异常时模块自动退场，等于免费回滚。

---

## 7. 谁守哪条规则

| 规则 | 守它的位置（`tools/build_dualhud_mod.py`） |
|---|---|
| 容器结构 + 两处 FNV + 区间/重叠/单调 | `smod.validate_payload`（跑的是仓库自带读取器，不是我们自己写的） |
| 钩子原厂字节 | 直接从 `fw/libObj.so`、`fw/viewUnified2.so` 切片，与 `original` 比 |
| 跳板落点 | `hooks` 循环里用 capstone 反汇编 + 断言 `== target+fixup` |
| patch 区完整性 | `asm()` 的 `len(enc)==size` 断言 + 逐条反汇编目视 |
| pool 落点 | 遍历 `code[:0x300]` 的每条 `ldr [pc,...]`，断言落在 `[0x200, 0x200+7*4)` |
| 载荷结构 | `parse()` 重解析：`w_end/r_len`、偏移单调、末块 `+4`、尾段长度 |
| 重定位仿真 | 两组不同基址，5 个槽全部落回各自库映射（`file`/`bss` 分别标注） |
| 入口返回值 | `movs r0,#3` 在反汇编里可见 |

---

## 8. 上机前 checklist

1. `smod.validate_payload` 过；`hook_count`、`nrel`、文件总长与预期一致
2. 两个钩子点的 `original` 与固件逐字节相同（固件版本换过就必须重取）
3. 跳板断言过：`Align4(target+4)+imm == target+fixup`
4. patch 区没切断指令；回跳点是原指令起点
5. 重放的调用目标与原厂一致（这条只能人看，工具看不出语义）
6. 所有 pool 槽要么是链接地址（带库号），要么是普通常量（不带库号）——**常量绝不能登记重定位**
7. 首次安装 `flags=0`：钩子只计数，不改外观
8. 便签/载荷偏移 `< ref_hi−ref_lo`，且两者不重叠
9. 准备回滚：删 SD 上那个 `.mod` → 拔电池冷启（内存态归零）

---

## 9. 我们现在这个模块的参数（照此对齐即可）

| 项 | 值 |
|---|---|
| 文件 | `build/DualHud.mod`，3864 B，flags=4，bss=0，hook_count=2 |
| on/off | `code+0x100` / 同址（返回 3） |
| H0 | target `0x062E979A`(libObj+0x5E979A)，patch 12，fixup 6，entry `code+0x000` |
| H1 | target `0x1579BFC8`(vu2+0x1B5FC8)，patch 12，fixup 8，entry `code+0x080` |
| pool | `code+0x200`，7 槽，5 条重定位（libObj×4、vu2×1） |
| 载荷 | `code+0x300`，2852 B（4 B tag `0x7E008029` + 2847 B 记录） |
| 便签 | `libObj+0x1468C00`，64 B（magic/hits/swap_hits/len/**flags**/mode） |
| 载荷区 | `libObj+0x1468000`，2852 B（每次 on 重新拷入） |