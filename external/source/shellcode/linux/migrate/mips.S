#if _MIPS_SIM == _ABI64
#define LOAD ld
#define STORE sd
#define ADDIU daddiu
#define WORD 8
#define FRAME 128
#define NAME 96
#define SYS_FORK 5056
#else
#define LOAD lw
#define STORE sw
#define ADDIU addiu
#define WORD 4
#define FRAME 64
#define NAME 48
#define SYS_FORK 4002
#endif
.set noreorder
.set nomips16
.text
.global _start
_start:
    /* A0 points to {image, entry, transport_fd, channel}. */
    move $s0, $a0
    li $v0, SYS_FORK
    syscall
    beq $v0, $zero, child
    nop
    break 0
child:
    LOAD $s1, 0($s0)
    LOAD $t9, WORD($s0)         /* MIPS PIC entry requires t9. */
    LOAD $s2, (2*WORD)($s0)
    LOAD $s3, (3*WORD)($s0)
    ADDIU $sp, $sp, -FRAME
    li $t0, 3
    STORE $t0, 0($sp)
    ADDIU $t0, $sp, NAME
    STORE $t0, WORD($sp)
    STORE $s2, (2*WORD)($sp)
    STORE $s3, (3*WORD)($sp)
    STORE $zero, (4*WORD)($sp)
    STORE $zero, (5*WORD)($sp)
    li $t0, 7                  /* AT_BASE */
    STORE $t0, (6*WORD)($sp)
    STORE $s1, (7*WORD)($sp)
    STORE $zero, (8*WORD)($sp)  /* AT_NULL */
    STORE $zero, (9*WORD)($sp)
    li $t0, 109
    sb $t0, NAME($sp)
    sb $zero, (NAME+1)($sp)
    move $ra, $zero
    jr $t9
    nop
