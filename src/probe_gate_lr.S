@ Gate1 校准采样桩（照 M3 的 g_gate1_lr 白名单做法）
@
@ 挂载：vu2 GOT 槽 0xB867A4（ViewBaseProduct::UserGetLayoutMode 导入槽）。
@ 桩内复刻原函数两条指令（this + dev*4 + 0x13c 取 mode），不改任何 .text 指令。
@
@ 只在 mode == 4 时，把调用点返回地址 lr **去重**记进制；
@ 表结构：+0x00 = count(u32)，+0x04 起 64 项 × 4 B（lr，绝对运行期地址）。
@ 用途：在水平仪页停留若干秒后 dump，得到该页全部 mode==4 调用点，
@       再从中挑出「直方图放行」那一个（M3 的 Gate1 白名单等价物）。
@
@ 占位 0xDEAD0061 = 便签基址（装桩时替换成 libObj+0x1468000）
.syntax unified
.thumb
push {r4, r5, r6, lr}
mov r4, lr
add.w r1, r0, r1, lsl #2
ldr.w r2, [r1, #0x13c]
cmp r2, #4
bne .Lret
ldr r3, =0xDEAD0061
ldr r5, [r3]
movs r6, #0
.Lloop:
cmp r6, r5
bge .Lapp
add.w r12, r3, r6, lsl #2
ldr.w r12, [r12, #4]
cmp r12, r4
beq .Lret
adds r6, #1
b .Lloop
.Lapp:
cmp r5, #64
bhs .Lret
add.w r12, r3, r5, lsl #2
str r4, [r12, #4]
adds r5, #1
str r5, [r3]
.Lret:
mov r0, r2
pop {r4, r5, r6, pc}
