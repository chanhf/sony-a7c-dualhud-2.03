@ 定时器注册观测桩：记录 WidgetBase::addTimer(this, type, period, &ID)。
@
@ 挂在 GOT 槽（调用方经 PLT 进来），记账后 bx 原函数，行为不变。
@ 环形 64 条 × 16 B，每条 (lr, this, type, period)；头 +0x00 = 累计次数。
@ 占位 0xDEAD0071 = 便签基址，0xDEAD0072 = 原函数地址|1
.syntax unified
.thumb
push {r6, r7, lr}
mov r6, lr
mov r12, r2
ldr r7, =0xDEAD0071
ldr r3, [r7]
adds r3, #1
str r3, [r7]
subs r3, #1
movs r2, #0x3f
ands r3, r2
lsls r2, r3, #4
adds r2, r2, #8
adds r2, r2, r7
str r6, [r2, #0]
str r0, [r2, #4]
str r1, [r2, #8]
str r12, [r2, #12]
pop {r6, r7, lr}
ldr r3, =0xDEAD0072
bx r3
