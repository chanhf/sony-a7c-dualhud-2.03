@ ram 探针 Stub：挂在 libra::RecordPtr::getResID 入口，把 this 头 0x40 字节抄进 rw-p 便签
@
@ 挂钩方式：把入口前 4 字节（b0 b5 00 af = push {r4,r5,r7,lr} / add r7,sp,#0）
@ 换成 b.w <cave>；stub 跑完先补回这两条原厂指令，再跳回 entry+4。
@
@ 重要（上游 B21）：libObj 的 r-xp 段**只能执行不能写**。代码可以放那儿，
@ 但运行时往那段写数据会立刻 SIGSEGV。所以数据区必须放 rw-p：
@   便签 = libObj .bss 尾部 0x07880400（rw-p 0x0785D000-0x0789C000 之内）
@
@ 数据布局：
@   +0x00 .. +0x03   调用计数
@   +0x40 .. +0x7F   this 头 0x40 字节
@
@ 0xDEADBEEF 由 ram_dualhud.py 按运行期基址替换为 (entry+4)|1

    .syntax unified
    .thumb

hook:
    push    {r0-r3, lr}
    movw    r1, #0x0440
    movt    r1, #0x0788          @ 便签 +0x40 = 数据区
    movs    r2, #0x40
copy_loop:
    ldrb    r3, [r0], #1
    strb    r3, [r1], #1
    subs    r2, #1
    bne     copy_loop

    movw    r3, #0x0400
    movt    r3, #0x0788          @ 便签 +0x00 = 计数
    ldr     r2, [r3]
    adds    r2, #1
    str     r2, [r3]

    pop     {r0-r3, lr}

    @ 补回被覆盖的两条原厂指令
    push    {r4, r5, r7, lr}
    add     r7, sp, #0

    .align  4
    ldr     r3, [pc, #0]
    bx      r3
    .word   0xDEADBEEF
