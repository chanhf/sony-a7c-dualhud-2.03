@ 观测桩A：F_start 内 subscribe 调用点计数（只加一，不改语义）。
@ 挂载点 vu2 0x8642BE（原 `bl 0x49AD40`，字节 36f43ffd，lr = 0x8642C2）
@ 手法：计数后用 bx 尾调 subscribe，lr 不变，返回仍落 0x8642C2。
@ 占位 0xDEAD0039 = subscribe|1，0xDEAD003B = 计数单元
.syntax unified
.thumb
push {r0, r1, r2, r3, r12, lr}
ldr r1, =0xDEAD003B
ldr r2, [r1]
adds r2, #1
str r2, [r1]
pop {r0, r1, r2, r3, r12, lr}
ldr r3, =0xDEAD0039
bx r3
