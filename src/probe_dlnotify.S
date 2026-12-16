@ 实验桩：水平仪元素构造时请求开启"数字水平仪"通知流（数字水平仪才是水平仪的数据源）。
@
@ 挂载点 vu2 0x4FF92C（PAS 水平仪元素构造），原头 8 字节 b0b500af054c0546：
@   push {r4,r5,r7,lr} / add r7,sp,#0 / ldr r4,[pc,#0x14] / mov r5,r0
@ 回跳 0x4FF934（bl 基类构造），此时 r4 = 原字面量 0x00684906、r5 = self、r7 与栈均按原样。
@
@ 与 B63 的区别：B63 调的是 startOrientationRollNotify（AF 的 roll 流，两条流不同），
@ 本桩调 InputService::startDigitalLevelNotify（libObj 0x11C1FC，无参、请求式）。
@ 占位 0xDEAD0037 = startDigitalLevelNotify|1，0xDEAD0038 = 0x4FF934|1
.syntax unified
.thumb
push {r4, r5, r7, lr}
add r7, sp, #0
ldr r4, =0x00684906
mov r5, r0
push {r0, r1, r2, r3, r12, lr}
movs r0, #0
ldr r3, =0xDEAD0037
blx r3
pop {r0, r1, r2, r3, r12, lr}
ldr r3, =0xDEAD0038
bx r3
