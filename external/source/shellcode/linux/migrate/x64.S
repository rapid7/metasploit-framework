.intel_syntax noprefix
.text
.global _start
_start:
    /* RDI points to {image, entry, transport_fd, channel}. */
    mov r12, rdi
    mov eax, 57                 /* __NR_fork */
    syscall
    test rax, rax
    jz child
    int3
child:
    mov r11, [r12 + 8]
    sub rsp, 128
    mov qword ptr [rsp], 3
    lea rax, [rsp + 96]
    mov [rsp + 8], rax
    mov rax, [r12 + 16]
    mov [rsp + 16], rax
    mov rax, [r12 + 24]
    mov [rsp + 24], rax
    xor eax, eax
    mov [rsp + 32], rax
    mov [rsp + 40], rax
    mov qword ptr [rsp + 48], 7  /* AT_BASE */
    mov rdx, [r12]
    mov [rsp + 56], rdx
    mov [rsp + 64], rax         /* AT_NULL */
    mov [rsp + 72], rax
    mov word ptr [rsp + 96], 109
    xor ebp, ebp
    jmp r11
