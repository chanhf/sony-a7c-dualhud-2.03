@ 观测桩：记录 ViewBaseProduct::UserGetLayoutMode(this, dev) 的每一次调用。
@
@ 【与以往所有桩的根本区别】本桩不改任何 .text 指令，只改 vu2 的一个 GOT 槽：
@   vu2 GOT 0xB867A4（UserGetLayoutMode 的导入槽）
@ 装桩 = 往这个 4 字节槽里写本桩地址|1；摘桩 = 写回原值。
@
@ 【为什么可以不复刻原函数】原函数（vu2 0x49D96C）只有 14 字节：
@   add.w r1, r0, r1, lsl #2      ; r1 = this + dev*4
@   ldr.w r0, [r1, #0x13c]        ; 返回 *(this + dev*4 + 0x13c)
@ 所以本桩直接复刻这两条，语义完全等价，不需要再调用原函数，
@ 也就不存在"原函数地址/状态"这一类前置假设。
@
@ 【记什么】环形 8 条，每条 16 字节：
@   +0x08 = 调用点返回地址 lr（减 vu2 基址即上游的 "CALL_RET"）
@   +0x0C = this（ViewBaseProduct 实例）
@   +0x10 = dev
@   +0x14 = 返回的 mode 值
@ 缓冲头 +0x00 = 累计调用次数 u32。
@
@ 占位 0xDEAD0051 = 缓冲基址（装桩时替换成 libObj+0x1468100）
.syntax unified
.thumb
push {r4, r5, r6, lr}
mov r4, lr
mov r5, r0
mov r6, r1
ldr r3, =0xDEAD0051
ldr r2, [r3]
adds r2, #1
str r2, [r3]
subs r2, #1
movs r1, #7
ands r2, r1
lsls r1, r2, #4
adds r1, r1, #8
adds r3, r3, r1
str r4, [r3, #8]
str r5, [r3, #0xc]
str r6, [r3, #0x10]
add.w r1, r5, r6, lsl #2
ldr.w r0, [r1, #0x13c]
str r0, [r3, #0x14]
pop {r4, r5, r6, pc}
