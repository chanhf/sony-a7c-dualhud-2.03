@ 诊断桩：挂在 LkmDispmode::GetMode 入口，记录调用者返回地址与真实模式，
@ 然后返回**真实模式**（不改变任何行为）。目的是拿到上游 Gate1 那种
@ "哪个调用点在问模式" 的信息，为后续精确过滤做准备。
@
@ 入口：r0 = self（LkmDispmode 对象），lr = 调用者返回地址
@ 出口：r0 = [self+0xc]（与原函数完全一致）
@
@ 便签 2 布局（scratch + 0x100 起，避开桩 1 用的 +0/+4）：
@   +0x00 调用计数
@   +0x08 起 8 组环形记录，每组 8 字节：{lr, mode}
@
@ 占位 0xDEAD0017 = 便签 2 运行期地址，install 时替换。
.syntax unified
.thumb
push {r1, r2, r3, lr}
ldr r1, =0xDEAD0017
ldr r2, [r1, #0]
adds r2, #1
str r2, [r1, #0]
ands r3, r2, #7
lsls r3, r3, #3
adds r3, r1, r3
str lr, [r3, #8]
ldr r0, [r0, #12]
str r0, [r3, #12]
pop {r1, r2, r3, pc}
