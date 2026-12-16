@ PAS_Histogram::cast 入口计数桩
@
@ 目的：区分「页 3 上直方图控件有没有被创建」
@   GEN_Histogram::C1 在 vu2 里唯一调用点是 PAS_Histogram::cast+0x21A，
@   而 cast 本身零直接调用者（被控件标签表用函数指针调用）→ 只能运行时计数。
@
@ 挂法：PAS_Histogram::cast 入口（vu2 0x831AD0）前 8 字节换成
@   ldr.w pc,[pc,#0] + <桩地址|1>（8 B 跳板，install 时由脚本写入）
@ 桩内重放被覆盖的 4 条指令（push/mov r5/mov r7/ldr r4），并把手写的
@   PC 相对取值替换成常量 X = *(0x831AF4)，随后跳回 0x831AD8 继续执行 add r4,pc。
@
@ 占位：0xDEAD0071 = X 常量；0xDEAD0072 = 便签基址；0xDEAD0073 = 返回地址
@ 便签：+0x00 = 累计调用次数 u32
.syntax unified
.thumb
push {r4, r5, r7, lr}
mov r5, r0
add r7, sp, #0
ldr r4, =0xDEAD0071
ldr r12, =0xDEAD0072
ldr r3, [r12]
adds r3, #1
str r3, [r12]
ldr r3, =0xDEAD0073
bx r3
