.global _start
_start:
    movdqu 4(%rdi), %xmm0
    movdqa (%rdi), %xmm1
    paddq %xmm1, %xmm0
    movdqu %xmm0, 4(%rdi)
    movq %xmm0, %rax
    bt %rsi, %rax
    setc %cl
    shl $2, %cl
    add %cl, %al
    ret
