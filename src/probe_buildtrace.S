@ 观测桩：记录每一次"建版式"的 (记录id, self, 调用者返回地址)，用于对比第 2 页与第 3 页。
@
@ 挂载点 libObj 0x5E9778（建版式入口），原头 8 字节 2de9f04f 93b006af 即
@   push.w {r4,r5,r6,r7,r8,r9,r10,r11,lr} / sub sp,#0x4c / add r7,sp,#0x18
@ 桩按原样搭帧，把 (r1=记录id, r0=self, lr) 写进便签环形缓冲，再跳回 0x5E9780。
@ 便签：+0x0 计数，+0x8 起 16 条，每条 16 字节：+0 保留 / +4 保留 / +8 id / +C self / +10 lr
@ 占位 0xDEAD0051 = 便签基址，0xDEAD0052 = 0x5E9780|1
.syntax unified
.thumb
mov r12, lr
push.w {r4, r5, r6, r7, r8, r9, r10, r11, lr}
sub sp, #0x4c
add r7, sp, #0x18
push {r0, r1, r2, r3, r12, lr}
mov r2, r1
mov r3, r0
ldr r1, =0xDEAD0051
ldr r0, [r1]
adds r0, #1
str r0, [r1]
subs r0, #1
cmp r0, #16
bhs skip
lsls r0, r0, #4
adds r0, r0, r1
str r2, [r0, #8]
str r3, [r0, #0xc]
str r12, [r0, #0x10]
skip:
pop {r0, r1, r2, r3, r12, lr}
ldr r3, =0xDEAD0052
bx r3
