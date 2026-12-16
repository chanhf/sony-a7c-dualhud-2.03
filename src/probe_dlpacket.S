@ 取数观测桩：把数字水平仪的 24 字节原始数据包整块抄进便签。
@
@ 挂载点 libObj 0x11C20E（原 8 字节 0546 90b9 3c68 0323 =
@   mov r5,r0 / cbnz r0,失败 / ldr r4,[r7,#4] / movs r3,#3）
@ 桩复刻这三条语义，成功后把 [r4, r4+0x18) 抄进环形缓冲，再跳回 0x11C218（mov r1,r4）。
@ 便签：+0x0 计数（u32，只增不减），+0x8 起 8 条，每条 24 字节原始包。
@ 占位：0xDEAD0061 = 便签基址，0xDEAD0062 = 失败出口 0x11C238|1，0xDEAD0063 = 回跳 0x11C218|1
.syntax unified
.thumb
mov r5, r0
cbz r0, ok
ldr r3, =0xDEAD0062
bx r3
ok:
ldr r4, [r7, #4]
movs r3, #3
push {r0, r1, r2, r3, r12, lr}
ldr r0, =0xDEAD0061
ldr r1, [r0]
adds r1, #1
str r1, [r0]
subs r1, #1
movs r2, #7
ands r1, r2
lsls r2, r1, #3
adds r2, r2, r2, lsl #1
adds r2, r2, r0
ldr r3, [r4]
str r3, [r2, #8]
ldr r3, [r4, #4]
str r3, [r2, #0xc]
ldr r3, [r4, #8]
str r3, [r2, #0x10]
ldr r3, [r4, #0xc]
str r3, [r2, #0x14]
ldr r3, [r4, #0x10]
str r3, [r2, #0x18]
ldr r3, [r4, #0x14]
str r3, [r2, #0x1c]
pop {r0, r1, r2, r3, r12, lr}
ldr r3, =0xDEAD0063
bx r3
