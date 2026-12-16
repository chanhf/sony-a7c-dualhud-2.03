@ probe_route.S  route 采样桩（只记录，不改行为）
@ 挂载：libObj 0x5EECE6 (ux::wgtlay::LayoutConverter::getLayoutMasterWidgetID) 入口 8 B
@ 8 B 跳板 = dff800f0 + 桩地址|1；桩里重放被覆盖的 4 条指令后跳回 0x5EECEE
@ 便签 libObj+0x1470000：+0 = count，+4 起 64 项 ×(r1, r2)
@ 占位：0xDEAD0007 便签地址，0xDEAD0008 返回地址（build 时填运行时绝对地址）
@
@ 记录 r1/r2 只做数值拷贝，绝不 deref，保证不可能因参数类型崩溃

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
    lsls    r6, r5, #3
    add     r6, r6, #4
    add     r6, r4, r6
    str     r1, [r6]
    str     r2, [r6, #4]
skip:
    pop     {r0, r1, r2, r3, r4, r5, r6, lr}
    push    {r4, r7, lr}
    sub     sp, #0xc
    add     r7, sp, #8
    mov     r4, r1
    ldr     r3, =0xDEAD0008
    bx      r3
