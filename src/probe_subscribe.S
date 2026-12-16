@ 实验桩：水平仪元素构造时附带 subscribe(1)，尝试开启姿态流。
@
@ 挂载点 vu2 0x4FF92C（PAS 水平仪元素构造），原头 8 字节 b0b500af054c0546：
@   push {r4,r5,r7,lr} / add r7,sp,#0 / ldr r4,[pc,#0x14] / mov r5,r0
@ 回跳 0x4FF934（bl 基类构造），此时必须已备好：
@   r4 = 0x00684906（原字面量，后续 add r4,pc 才能算出同样的基址）
@   r5 = r0 = self，r7 与栈按原样
@
@ subscribe(0x49AD40) 的语义是 *global |= mask，首个订阅者才真正 start，
@ 故本桩重复执行是幂等的，不会累加、不会泄漏。
@
@ 占位：0xDEAD0037 = subscribe 运行期地址 | 1
@       0xDEAD0038 = 0x4FF934 | 1
.syntax unified
.thumb
push {r4, r5, r7, lr}
add r7, sp, #0
ldr r4, =0x00684906
mov r5, r0
push {r0, r1, r2, r3, r12, lr}
movs r0, #1
ldr r3, =0xDEAD0037
blx r3
pop {r0, r1, r2, r3, r12, lr}
ldr r3, =0xDEAD0038
bx r3
