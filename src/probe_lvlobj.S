@ 观测桩：钉住水平仪元素实例指针，供外部反复采样对象字段。
@
@ 挂载点 vu2 0x4FF92C（PAS 水平仪元素构造），原头 8 字节 b0b500af054c0546：
@   push {r4,r5,r7,lr} / add r7,sp,#0 / ldr r4,[pc,#0x14] / mov r5,r0
@ 回跳 0x4FF934（bl 基类构造），此时 r4 = 原字面量 0x00684906，r5 = self，r7 与栈均按原样。
@
@ 只把 self 与构造次数写进便签，不触碰对象内部任何字段。
@ 占位 0xDEAD003B = 便签基址，0xDEAD0038 = 0x4FF934 | 1
.syntax unified
.thumb
push {r4, r5, r7, lr}
add r7, sp, #0
ldr r4, =0x00684906
mov r5, r0
push {r1, r2, r3, lr}
ldr r1, =0xDEAD003B
str r0, [r1]
ldr r2, [r1, #4]
adds r2, #1
str r2, [r1, #4]
pop {r1, r2, r3, lr}
ldr r3, =0xDEAD0038
bx r3
