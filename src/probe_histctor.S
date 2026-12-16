@ 诊断桩 3：挂在直方图元素构造函数 vu2 0x4FF830 入口。
@ 目的：判断"在水平仪页(第3页)时，直方图元素到底有没有被构造"。
@   有构造 -> 门控在渲染/挂载层；无构造 -> 门控在决定是否创建元素的上层。
@
@ 原函数头 8 字节：b0b5 00af 054c 0546
@   push {r4,r5,r7,lr} / add r7,sp,#0 / ldr r4,[pc,#0x14] / mov r5,r0
@ 其中 ldr 是 pc 相对， trampolining 时必须改成绝对装载同一个字面量
@ （0x00684A02），这样回到 0x4FF83E 的 `add r4,pc` 才能得到同样的 GOT 基址。
@
@ 便签 3（SCRATCH+0x200）：+0 构造次数，+4 末次调用者返回地址
@ 占位：0xDEAD0027 = 便签3 运行期地址；0xDEAD0028 = 返回地址(ctor+8, bit0=1)
.syntax unified
.thumb
push {r4, r5, r7, lr}
add r7, sp, #0
ldr r4, =0x00684A02
mov r5, r0
push {r1, r2, r3, lr}
ldr r1, =0xDEAD0027
ldr r2, [r1, #0]
adds r2, #1
str r2, [r1, #0]
str lr, [r1, #4]
pop {r1, r2, r3, lr}
ldr r3, =0xDEAD0028
bx r3
