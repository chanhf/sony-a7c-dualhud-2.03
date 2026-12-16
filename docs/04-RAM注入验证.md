# RAM 注入验证（照 sony-a7c-menu-touch-2.03 的做法）

上游：`chanhf/sony-a7c-menu-touch-2.03`（A7C 2.03 菜单触摸，v156 真机验收）。
它验证过的那套通道，正好是这次双显验证需要的东西：**不刷固件、不写 flash、
每次开机由电脑注入、断电即恢复原厂**。

## 一、从那个项目直接拿来用的东西

| 项目 | 值 | 我们怎么用 |
|---|---|---|
| 目标进程 | `im.elf`，pid 一般 162（脚本仍按 `pidof` 取） | 同一个进程 |
| 代码洞穴 | `0x754F800`（可用到 `0x7550000`，2048 B） | 放探针 stub |
| 清理区 | `0x754F700 ~ 0x7550000` | 注入前清零、退出时清零 |
| 便签 | `0x0780DC00`，长 `0x50` | 存 `this` 头 0x40 字节与调用计数 |
| 挂钩手法 | 入口 4 字节改 `b.w cave`（**绝不能用 bl，会改 lr**） | 挂 `getResID` 入口 |
| 读写通道 | `busybox dd if/of=/proc/<pid>/mem bs=1` + `xxd -p` 回读 | 现成脚本照搬 |
| 自检 | keystone 汇编 → capstone 反汇编 → 查自跳 / 落点 / NEON / 尺寸 | `tools/asm_check.py` |
| 校验纪律 | 每次写都回读比对，失败自动回写原厂 | 已在 `ram_dualhud.py` 里落实 |

`viewUnified2.so` 基址 `0x162a0000` 那条是它那台机器启动后的实测值，**不能写死**：
我们的脚本一律从 `/proc/<pid>/maps` 现取模块基址，再 `base + 符号 vaddr` 算地址。

## 二、这次要验证的两件事

### 验证 1：版式记录到底在内存哪、由谁指过去（只读探针）

- 挂钩点：`libObj.so` 的 `libra::RecordPtr::getResID` 入口 `vaddr 0x00861121`，
  覆盖的前 4 字节原厂值是 `b0 b5 00 af`（`push {r4,r5,r7,lr}` / `add r7,sp,#0`）。
- 探针 56 B（`src/probe_getresid.S`，已汇编并自检通过）：

```
push {r0-r3,lr}          ; 保参数，r0 = this
movw/movt r1, 0x0780DC00 ; 便签
movs r2, #0x40
loop: ldrb r3,[r0],#1 ; strb r3,[r1],#1 ; subs r2,#1 ; bne loop
计数 +1（便签 +0x4C）
pop {r0-r3,lr}
push {r4,r5,r7,lr}       ; 补回被覆盖的两条原厂指令
add r7, sp, #0
ldr r3,[pc,#0] ; bx r3 ; .word (entry+4)|1
```

- 读回便签后，脚本对 `this` 头里每个像指针的字做一次 0x24 字节解引用，
  用记录指纹认人：`+0x18 == 0x38`（tbl）、`+0x1C == 0x9a0`（w_end）、
  `+0x20 == 0xae1`（r_len=2785）。命中的那个字就是「对象 → 版式记录」的指针字段，
  偏移会缓存到 `out/probe_result.json`。

### 验证 2：把补丁记录写进去，看屏幕（等长原地改写）

A7R3A 的补丁记录比原版长 62 B（多一个 60 B 的 master + 表项 +2），
直接原地写会踩坏后面的数据，所以这次把 **尾部填充让出来**：

```
原记录：header 0x38 | 表(1+40*2) | 控件体 | w_end=0x9a0 | tail 321 B | r_len 2785
补丁后：header 0x38 | 表(1+41*2) | 控件体+60 B | w_end=0x9de | tail 259 B | r_len 2785
```

总长不变、`r_len` 不变 → **只写 2785 B，不改任何指针、不改任何长度字段**。
产物：`out/record_0x29_inplace.bin`（2785 B，41 控件，含 `0xd1153927`）。

这比 A7R3A 的「换指针 + 换长度」少动两处状态，回滚也只是把原记录写回同一地址。

## 三、跑法

相机连上、终端会话就绪后（会话目录写进 `D:\fw203\touch_probe\session.txt` 或设 `ZV_SESSION`）：

```powershell
cd D:\fw203\level_histo\a7c-dualhud

python ram\ram_dualhud.py status         # pid、libObj 基址、入口字节是否原厂
python ram\ram_dualhud.py probe          # 挂钩 60 秒，期间拨一下 DISP 档位
python ram\ram_dualhud.py patch 0x29     # 先试运行（只校验不写）
python ram\ram_dualhud.py patch 0x29 --yes
python ram\ram_dualhud.py restore 0x29   # 随时还原
```

`probe` 结束时会把钩点写回原厂、洞穴清零；`patch` 写前会用本机 uxc 的原记录做
md5 比对，不一致直接拒绝；写后逐块回读校验。

## 四、当前状态（说清楚边界）

- ✅ 探针 stub 已用 keystone 汇编（56 B）并过 capstone 自检：无自跳、分支落点合法、
  NEON 0、解码完整、远小于 2048 B 洞穴。
- ✅ 注入脚本写完并做过语法检查；相机离线时给出明确提示（本机 `sess_cam347` 已失效）。
- ⏳ 真机尚未执行：`this` 里的记录指针偏移、`0x29` 是否就是水平档，都要 probe 一次才知道。
- ⚠️ 若记录所在页是只读（从 rootfs 映射），`dd of=/proc/mem` 会失败；那时改用
  「洞穴放记录 + 改指针字段」，但 2785 B 放不进 2048 B 洞穴，需要另找可写空间——
  这条已记进 `docs/03` 的风险表，先不动。

## 五、和 code 注入版的取舍

`src/dual_hud_a7c.c` 是「预加载 .so + 改 GOT 槽」的常驻方案；本条 RAM 路线是
「一次注入、断电即无」的验证方案。两者共用同一套偏移表与同一份记录产物，
验证通过后再决定要不要做成常驻。
