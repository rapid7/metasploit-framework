.syntax unified
.arm
.text
.global _start
_start:
    /* R0 points to {image, entry, transport_fd, channel}. */
    mov r8, r0
    mov r7, #2                  /* __NR_fork */
    svc #0
    cmp r0, #0
    beq child
    bkpt #0
child:
    ldm r8, {r4-r6}             /* image, entry, transport_fd */
    ldr r8, [r8, #12]           /* channel */
    sub sp, sp, #64
    mov r0, #3
    str r0, [sp]
    add r0, sp, #48
    str r0, [sp, #4]
    str r6, [sp, #8]
    str r8, [sp, #12]
    mov r0, #0
    str r0, [sp, #16]
    str r0, [sp, #20]
    mov r1, #7                  /* AT_BASE */
    str r1, [sp, #24]
    str r4, [sp, #28]
    str r0, [sp, #32]           /* AT_NULL */
    str r0, [sp, #36]
    mov r1, #109
    str r1, [sp, #48]
    mov fp, #0
    mov lr, #0
    bx r5
