@ E3 观测探针：挂在 libra::RecordPtr::getResID 入口（libObj.so file 0x861120）
@
@ 与上一版（probe_getresid.S）的区别：上一版拿不到返回值，只能抄 this 头 0x40 字节。
@ 这一版用"跳板"取返回值，并按 res_id 过滤，只关心版式记录那一路。
@
@ 结构：
@   hook  -- 保存 lr/rec_ptr -> bl tramp -> 判 res_id == 0x02008029 -> 记账 -> 原样返回
@   tramp -- 原函数 24 字节的等价重编（两条 bl + 一条尾 b.w 换成寄存器间接跳转）
@
@ 原函数（0x861120，24 B）：
@   push {r4,r5,r7,lr} / add r7,sp,#0 / mov r4,r0
@   bl 0x854790 / bl 0x854946 / mov r1,r4
@   pop.w {r4,r5,r7,lr} / b.w 0x85e27c          <- 尾调用，返回值直接回给调用者
@
@ 数据布局（rw-p 便签，基址由装机脚本填 0xDEAD0004）：
@   +0x00  总调用计数
@   +0x04  命中 0x02008029 的次数（只增不动，环形取 idx）
@   +0x40 起 16 个槽 × 16 B：+0 rec_ptr / +4 调用者 lr / +8 *(void**)rec_ptr
@
@ 占位常量（装机时按运行期基址替换）：
@   0xDEAD0004  便签基址（rw-p）
@   0xDEAD0001  base + 0x854790 | 1
@   0xDEAD0002  base + 0x854946 | 1
@   0xDEAD0003  base + 0x85e27c | 1

    .syntax unified
    .thumb

hook:
    push    {lr}                    @ [sp+0] = getResID 的调用者 lr
    push    {r0}                    @ [sp+0] = rec_ptr, [sp+4] = lr
    bl      tramp
    mov     r12, r0                 @ r12 = res_id

    ldr     r2, =0xDEAD0004         @ 便签基址
    ldr     r3, [r2, #0]
    adds    r3, #1
    str     r3, [r2, #0]            @ 总调用计数

    ldr     r1, =0x02008029
    cmp     r0, r1
    bne     hook_ret

    ldr     r3, [r2, #4]
    adds    r3, #1
    str     r3, [r2, #4]            @ 命中计数
    subs    r1, r3, #1
    and     r1, r1, #0x0F
    lsls    r1, r1, #4
    adds    r1, r1, #0x40
    add     r1, r1, r2              @ 槽地址 = 便签 + 0x40 + idx*16

    ldr     r3, [sp, #0]            @ rec_ptr
    str     r3, [r1, #0]
    ldr     r3, [sp, #4]            @ 调用者 lr
    str     r3, [r1, #4]
    ldr     r3, [sp, #0]
    ldr     r3, [r3, #0]            @ 记录数据指针 = *(void**)rec_ptr
    str     r3, [r1, #8]

hook_ret:
    mov     r0, r12                 @ 原样返回 res_id
    pop     {r1}                    @ 丢掉保存的 rec_ptr
    pop     {pc}                    @ 取回 lr 返回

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
