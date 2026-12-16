@ probe_ctor.S  控件 ctor 入口采样桩（直方图 0x4FF830 / 水平仪 0x4FF92C 共用）
@ 8 B 跳板 = dff800f0 + 桩|1；桩里重放 push/add/ldr/
@ mov 四条，其中 ldr r4,[pc,#0x14] 是 PC 相对，必须换成绝对常量（0xDEAD0009）
@ 便签：+0 count，+4 起 64 项 = 调用者 lr（str lr 在 push 之后，lr 未被破坏）
@ 占位：0xDEAD0007 便签，0xDEAD0008 返回地址，0xDEAD0009 原 ldr 的取值

    .syntax unified
    .thumb

hook:
    push    {r0, r1, r2, r3, r4, r5, r6, lr}
    ldr     r4, =0xDEAD0007
    ldr     r5, [r4]
    cmp     r5, #64
    bhs     skip
    adds    r6, r5, #1
    str     r6, [r4]
    lsls    r6, r5, #2
    add     r6, r6, #4
    add     r6, r4, r6
    str     lr, [r6]
skip:
    pop     {r0, r1, r2, r3, r4, r5, r6, lr}
    push    {r4, r5, r7, lr}
    add     r7, sp, #0
    ldr     r4, =0xDEAD0009
    mov     r5, r0
    ldr     r3, =0xDEAD0008
    bx      r3
