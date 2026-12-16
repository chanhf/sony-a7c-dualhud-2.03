@ E3 观测探针 v3：录原始返回值，而不是只比对某个常量
@
@ v2 的问题：只统计 res_id == 0x02008029 的次数，得到 4459 次调用 / 0 次命中，
@ 说明这个函数返回的 id 跟版式常量不是一回事（或不是同一个数值域）。
@ v3 改成"全都录"：环形 32 槽，每槽 8 B = res_id + 调用者 lr。
@
@ 数据布局（rw-p 便签，基址由装机脚本填 0xDEAD0004）：
@   +0x00  总调用计数
@   +0x04  命中 0x02008029 次数
@   +0x08  命中 0x0200802a 次数
@   +0x40 起 32 槽 × 8 B：+0 res_id / +4 lr
@
@ 占位常量同 v2：0xDEAD0004 便签 / 0xDEAD0001..3 三个外部目标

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

    @ 环形记录：idx = (total-1) & 0x1F，槽 8 B
    subs    r1, r3, #1
    and     r1, r1, #0x1F
    lsls    r1, r1, #3
    adds    r1, r1, #0x40
    add     r1, r1, r2
    str     r0, [r1, #0]            @ res_id
    ldr     r3, [sp, #4]            @ 调用者 lr
    str     r3, [r1, #4]

    @ 两个候选 id 的命中计数（判据用，不参与控制流）
    ldr     r1, =0x02008029
    cmp     r0, r1
    bne     chk2a
    ldr     r3, [r2, #4]
    adds    r3, #1
    str     r3, [r2, #4]
    b       done
chk2a:
    ldr     r1, =0x0200802a
    cmp     r0, r1
    bne     done
    ldr     r3, [r2, #8]
    adds    r3, #1
    str     r3, [r2, #8]
done:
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
