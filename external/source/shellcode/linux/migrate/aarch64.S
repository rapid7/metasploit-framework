.text
.global _start
_start:
    /* X0 points to {image, entry, transport_fd, channel}. */
    mov x19, x0
    mov x0, #17                 /* SIGCHLD */
    mov x1, xzr
    mov x2, xzr
    mov x3, xzr
    mov x4, xzr
    mov x8, #220                /* __NR_clone */
    svc #0
    cbz x0, child
    brk #0
child:
    ldp x20, x21, [x19]
    ldp x22, x23, [x19, #16]
    sub sp, sp, #128
    mov x0, #3
    add x1, sp, #96
    stp x0, x1, [sp]
    stp x22, x23, [sp, #16]
    stp xzr, xzr, [sp, #32]
    mov x0, #7                  /* AT_BASE */
    stp x0, x20, [sp, #48]
    stp xzr, xzr, [sp, #64]     /* AT_NULL */
    mov x0, #109
    str x0, [sp, #96]
    mov x0, xzr
    mov x29, xzr
    mov x30, xzr
    br x21
