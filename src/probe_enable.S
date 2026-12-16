@ 入口观测桩：挂在 PAS_WaterLeveling 激活开关 0x844CA2 内部 0x844CA6。
@
@ 原指令两条：add r7, sp, #0 ; mov r4, r0
@ 补丁：把这两条（4 B）换成 bl 洞穴；桩记一笔后原样执行这两条，bx lr 回 0x844CAA。
@ 因此行为完全不变（只是多了记账）。
@
@ 环形 8 条 × 16 B，每条 (lr, this, enable, pad)；头 +0x00 = 累计次数。
@ 占位 0xDEAD0071 = 便签基址。
.syntax unified
.thumb
push {r4, r5, r6}
mov r6, lr
ldr r4, =0xDEAD0071
ldr r3, [r4]
adds r3, #1
str r3, [r4]
subs r3, #1
movs r2, #7
ands r3, r2
lsls r3, r3, #4
adds r3, #8
add r3, r3, r4
str r6, [r3, #0]
str r0, [r3, #4]
str r1, [r3, #8]
pop {r4, r5, r6}
add r7, sp, #0
mov r4, r0
bx lr
