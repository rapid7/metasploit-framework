.intel_syntax noprefix
.text
.global _start
_start:
    /* EAX points to {image, entry, transport_fd, channel}. */
    mov esi, eax
    mov eax, 2                  /* __NR_fork */
    int 0x80
    test eax, eax
    jz child
    int3                        /* Return the child PID/error to the injector. */
child:
    mov edi, [esi + 4]
    sub esp, 64
    mov dword ptr [esp], 3
    lea eax, [esp + 48]
    mov [esp + 4], eax
    mov eax, [esi + 8]
    mov [esp + 8], eax
    mov eax, [esi + 12]
    mov [esp + 12], eax
    xor eax, eax
    mov [esp + 16], eax          /* argv terminator */
    mov [esp + 20], eax          /* envp terminator */
    mov dword ptr [esp + 24], 7  /* AT_BASE */
    mov edx, [esi]
    mov [esp + 28], edx
    mov [esp + 32], eax          /* AT_NULL */
    mov [esp + 36], eax
    mov word ptr [esp + 48], 109 /* "m" */
    xor ebp, ebp
    jmp edi
