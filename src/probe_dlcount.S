@ 观测桩：统计 InputService::startDigitalLevelNotify 被调用的次数。
@
@ 挂载点是 libObj 0x11C1FC，原头 8 字节：f0b5 83b0 00af 1148 即
@   push {r4,r5,r6,r7,lr} / sub sp,#0xc / add r7,sp,#0 / ldr r0,[pc,#0x44]
@ 桩按原样搭好栈帧与 r7，用绝对装载复刻那条 pc 相对 ldr（取同一字面量），
@ 计数后跳回 0x11C204（原 ldr 的下一条）。
@ 占位 0xDEAD0041 = 计数单元，0xDEAD0042 = 原 ldr 字面量，0xDEAD0043 = 0x11C204|1
.syntax unified
.thumb
push {r4, r5, r6, r7, lr}
sub sp, #0xc
add r7, sp, #0
push {r1, r2, r3, lr}
ldr r1, =0xDEAD0041
ldr r2, [r1]
adds r2, #1
str r2, [r1]
pop {r1, r2, r3, lr}
ldr r0, =0xDEAD0042
ldr r3, =0xDEAD0043
bx r3
