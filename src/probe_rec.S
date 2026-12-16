@ E6 观测桩：挂在 libObj 0x5E979A 那条 `bl 0x610648`（按 id 取记录）上
@ 记录：请求的 id、句柄地址、句柄里的记录数据指针
@ 不改任何数据、不解引用记录内容（B36 教训：只存，不读）
@
@ 汇编基准：base = 0x011919D2（= 洞穴在 libObj 内的偏移）
@ 这样 `bl 0x610648` 编码出来的相对偏移在运行期依旧正确（整体随 libObj 基址平移）
@ 占位 0xDEAD0007 = 便签（运行期绝对地址，装的时候回填）

    .syntax unified
    .thumb

hook:
    push    {r0, r1, r2, r3, r4, lr}  @ 6 字 = 24 B，保持 8 字节栈对齐（5 字会翻转对齐，可能坑 NEON/ldrd）
    bl      0x00610648                @ 真函数：按 id 取记录，返回 r0 = 句柄地址
    mov     r2, r0                    @ r2 = 句柄
    ldr     r3, [r0]                  @ r3 = 句柄[0] = 记录数据指针（不做任何解引用）
    ldr     r1, =0xDEAD0007           @ 便签
    ldr     r0, [r1]                  @ 计数
    and     r12, r0, #31
    lsl     r12, r12, #4
    add     r1, r1, #0x10
    add     r1, r1, r12
    ldr     r12, [sp, #4]             @ 存下来的 r1 = 请求的 id
    str     r12, [r1]                 @ [0] id
    str     r2,  [r1, #4]             @ [4] 句柄地址
    str     r3,  [r1, #8]             @ [8] 记录数据指针
    ldr     r1, =0xDEAD0007
    ldr     r0, [r1]
    adds    r0, r0, #1
    str     r0, [r1]                  @ 计数 +1
    pop     {r0, r1, r2, r3, r4, pc}  @ pc = 原返回地址
