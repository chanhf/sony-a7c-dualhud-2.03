@ E4 探针：替换 .data.rel.ro 虚表槽里的函数指针，记录调用者 lr
@
@ 与前面几代的关键差别：
@   挂钩点是"虚表槽"（可写段），不是函数入口，所以不需要 b.w、不受 ±16 MB 限制，
@   代码放 libObj 的零填充洞穴即可，槽里直接写 (cave|1)。
@
@ 行为：只记账，返回值恒为 0x02008029 —— 与原 thunk 完全等价，所以装上不影响任何逻辑。
@ 目的：量出"谁在调用这个版式身份 getter"，为后续 lr 门控（上游 dual_get_res_id_hook 的形态）取靶。
@
@ 数据布局（rw-p 便签，基址由装机脚本填 0xDEAD0004）：
@   +0x00  调用计数
@   +0x40 起 32 个 lr（各 4 B）
@
@ 不使用栈、不使用 r4-r11；只动 r0-r3 与 lr（全部 caller-saved / 返回值）

    .syntax unified
    .thumb

hook:
    ldr     r2, =0xDEAD0004
    ldr     r3, [r2, #0]
    adds    r3, #1
    str     r3, [r2, #0]            @ 计数
    subs    r1, r3, #1
    and     r1, r1, #0x1F
    lsls    r1, r1, #2
    adds    r1, r1, #0x40
    add     r1, r1, r2
    str     lr, [r1, #0]            @ 记调用者 lr
    ldr     r0, =0x02008029         @ 与原 thunk 完全一致的返回值
    bx      lr
