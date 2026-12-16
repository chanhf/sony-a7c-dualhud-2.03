.syntax unified
.thumb
    push {r4,r5,r6,r7,lr}
    sub sp, sp, #0xc
    add r7, sp, #0
    ldr r0, =0xDEAD0065
    ldr r6, =0xDEAD0061
    ldr r4, [r6, #0]
    adds r4, #1
    str r4, [r6, #0]
    pop {r4,r5,r6,r7,lr}
    push {r4,r5,r6,r7,lr}
    sub sp, sp, #0xc
    add r7, sp, #0
    ldr r0, =0xDEAD0065
    ldr r3, =0xDEAD0062
    bx r3
