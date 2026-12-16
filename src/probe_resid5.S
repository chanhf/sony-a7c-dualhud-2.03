@ E3 观测探针 v5：只记 res_id / lr / rec_ptr（不做任何解引用）
@
@ v4 的隐患：它执行 ldr r3,[r0]，把参数当指针。若 r0 实际是整数 id，
@ 这一下就是 SIGSEGV。本版彻底不解引用，安全性最高：
@   参数到底是"指针"还是"整数"，交给主机侧用 dd 读 /proc/<pid>/mem 去试
@   （主机侧读不了只会报错，对目标进程零影响）。
@
@ 数据布局（rw-p 便签，基址由装机脚本填 0xDEAD0004）：
@   +0x00  总调用计数
@   +0x04  保留
@   +0x40 起 16 槽 × 12 B：+0 res_id / +4 lr / +8 rec_ptr
@   总占用 0x40 + 16*12 = 0x100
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
    add     r1, r1, r1, lsl #1      @ idx*3
    lsls    r1, r1, #2              @ idx*12
    adds    r1, r1, #0x40
    add     r1, r1, r2              @ 槽地址

    str     r0, [r1, #0]            @ res_id
    ldr     r3, [sp, #4]
    str     r3, [r1, #4]            @ 调用者 lr
    ldr     r3, [sp, #0]
    str     r3, [r1, #8]            @ rec_ptr（不解引用）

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
