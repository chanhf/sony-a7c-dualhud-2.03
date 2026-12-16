@ E3 观测探针 v4：同时录 res_id / 调用者 lr / RecordPtr / 记录数据指针
@
@ v3 已经证明 res_id 是 0x0205cXXX 视图 id，不是版式 id。要闭环，必须拿到
@ "这个 id 背后是哪条 uxc 记录" —— 判据是记录头 +0x1C w_end、+0x20 r_len：
@   0x29 槽记录：w_end=0x9a0  r_len=0xae1
@   0x2a 槽记录：w_end=0x9ff  r_len=0xb4c
@ 只要某个 res_id 的数据指针头部对得上，就把 id 与槽位钉死。
@
@ 数据布局（rw-p 便签，基址由装机脚本填 0xDEAD0004）：
@   +0x00  总调用计数
@   +0x40 起 16 槽 × 16 B：+0 res_id / +4 lr / +8 rec_ptr / +12 data_ptr
@
@ 占位常量同前：0xDEAD0004 便签 / 0xDEAD0001..3 三个外部目标

    .syntax unified
    .thumb

hook:
    push    {lr}
    push    {r0}
    bl      tramp
    mov     r12, r0                 @ res_id

    ldr     r2, =0xDEAD0004
    ldr     r3, [r2, #0]
    adds    r3, #1
    str     r3, [r2, #0]            @ 总计数

    subs    r1, r3, #1
    and     r1, r1, #0x0F
    lsls    r1, r1, #4
    adds    r1, r1, #0x40
    add     r1, r1, r2              @ 槽地址

    str     r0, [r1, #0]            @ res_id
    ldr     r3, [sp, #4]
    str     r3, [r1, #4]            @ 调用者 lr
    ldr     r3, [sp, #0]
    str     r3, [r1, #8]            @ rec_ptr
    ldr     r3, [r3, #0]
    str     r3, [r1, #12]           @ 记录数据指针

    mov     r0, r12
    pop     {r1}
    pop     {pc}

    .align  4
tramp:
    push    {r4, r5, r7, lr}
    add     r7, sp, #0
    mov     r4, r0
    ldr     r3, =0xDEAD0001
    blx     r3
    ldr     r3, =0xDEAD0002
    blx     r3
    mov     r1, r4
    pop.w   {r4, r5, r7, lr}
    ldr     r3, =0xDEAD0003
    bx      r3
