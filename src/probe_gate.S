@ E5 门控桩：lr 命中建版式那一处才返回 0x0200802a，其余一律 0x02008029
@
@ 上游对应物（a7r3_dual_hud.c 的 dual_get_res_id_hook）：
@   if (res_id == RES_ID_LEVEL_OUTER && (lr & ~1) == LIBOBJ_PARSER_CALL_RET) { 换记录 }
@ A7C 上的实测值：
@   虚表 +0x24 槽被 blx 于 libObj 0x5EEEB6，返回地址 0x5EEEB8（lr 带 Thumb 位 = 0x5EEEB9）
@   紧接着 0x5EEECC 调 0x5E9778，把返回值当 id 传入（r1 = r0）—— 即"用这个 id 建版式"
@
@ 占位：0xDEAD0005 = 目标 lr（运行期 libObj 基址 + 0x5EEEB8）
@ 不改变任何对象身份；只影响这一次查询看到的 id。

    .syntax unified
    .thumb

hook:
    mov     r2, lr
    bic     r2, r2, #1              @ 去掉 Thumb 位
    ldr     r3, =0xDEAD0005
    cmp     r2, r3
    bne     normal
    ldr     r0, =0x0200802a         @ 建版式这一处：给直方图版式 id
    bx      lr
normal:
    ldr     r0, =0x02008029         @ 其余：原值不变
    bx      lr
