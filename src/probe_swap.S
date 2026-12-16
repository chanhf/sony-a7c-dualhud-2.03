@ E7a 换指针桩：按 id 取到记录后，把句柄里的指针换成我们的缓冲区
@ 只有 id == 0x02008029（水平仪版式）才换，其它一律原样
@
@ 与 E6 的关系：同一补丁点（0x5E979A 的 bl 0x610648），E6 只记账，E7 记账 + 换指针
@ 句柄布局（实测）：{ +0 = 记录指针, +4 = id }，8 字节
@
@ 汇编基准 base = 0x011919D2（跟随 libObj 基址平移）
@ 占位：0xDEAD0007 = 便签（计数/末次句柄），0xDEAD000B = 缓冲地址

    .syntax unified
    .thumb

hook:
    push    {r0, r1, r2, r3, r4, lr}
    bl      0x00610648              @ 真函数：按 id 取记录
    mov     r2, r0                  @ r2 = 句柄地址
    ldr     r1, [sp, #4]            @ 存下来的 r1 = 请求 id
    ldr     r3, =0x02008029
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
