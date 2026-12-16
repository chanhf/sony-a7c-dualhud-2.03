@ 观测桩B：F_stop 内 unsubscribe 调用点计数（只加一，不改语义）。
@ 挂载点 vu2 0x8641A6（原 `bl 0x49AD6C`，字节 36f4e1fd，lr = 0x8641AA）
@ 占位 0xDEAD003A = unsubscribe|1，0xDEAD003C = 计数单元
.syntax unified
.thumb
push {r0, r1, r2, r3, r12, lr}
ldr r1, =0xDEAD003C
ldr r2, [r1]
adds r2, #1
str r2, [r1]
pop {r0, r1, r2, r3, r12, lr}
ldr r3, =0xDEAD003A
bx r3
