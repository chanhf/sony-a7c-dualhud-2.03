@ E8a 换指针桩（第 2 页版）：只有请求 id == 0x0200802A（直方图版式）才换指针
@
@ 与 probe_swap.S 的差别：只改比较常量 0x02008029 -> 0x0200802A。
@ 目的：验证第 2 页也走同一条 0x5E9798 建版式链、可以被注入（副本内容先逐字节相同）。
@
@ 句柄布局（实测）：{ +0 = 记录指针, +4 = id }，8 字节
@ 占位：0xDEAD0007 = 便签（计数/末次句柄），0xDEAD000B = 缓冲地址

    .syntax unified
    .thumb

hook:
    push    {r0, r1, r2, r3, r4, lr}
    bl      0x00610648              @ 真函数：按 id 取记录
    mov     r2, r0                  @ r2 = 句柄地址
    ldr     r1, [sp, #4]            @ 存下来的 r1 = 请求 id
    ldr     r3, =0x0200802A
    cmp     r1, r3
    bne     done
    ldr     r3, =0xDEAD000B         @ 我们的缓冲
    str     r3, [r2]                @ 句柄->指针 换成缓冲
    ldr     r3, =0xDEAD0007         @ 记账
    ldr     r1, [r3]
    adds    r1, r1, #1
    str     r1, [r3]
    str     r2, [r3, #4]
done:
    pop     {r0, r1, r2, r3, r4, pc}
