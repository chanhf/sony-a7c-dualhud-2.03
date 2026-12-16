@ 观测桩：记录 GEN_IconLevelBar::setLevel(this, u8 level) 的每一次调用，然后转调原函数。
@
@ 只改 vu2 的一个 GOT 槽 0xB846C0（导入槽），不改任何 .text 指令。
@ 行为与原来完全一致：记账后 bx 到 libObj 的 setLevel 本体（保留 r0/r1，lr 用调用者的）。
@
@ 环形 8 条 × 16 B，每条 (lr, this, level, pad)；头 +0x00 = 累计次数。
@ 占位 0xDEAD0071 = 便签基址，0xDEAD0072 = 原函数地址|1
.syntax unified
.thumb
push {r6, r7, lr}
mov r6, lr
ldr r7, =0xDEAD0071
ldr r3, [r7]
adds r3, #1
str r3, [r7]
subs r3, #1
movs r2, #7
ands r3, r2
lsls r2, r3, #4
adds r2, r2, #8
adds r2, r2, r7
str r6, [r2, #0]
str r0, [r2, #4]
str r1, [r2, #8]
pop {r6, r7, lr}
ldr r3, =0xDEAD0072
bx r3
