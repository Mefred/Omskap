.global _start
_start:
    movdqu (%rdi), %xmm0
    movdqu 16(%rdi), %xmm1
    pslldq $3, %xmm0
    psrldq $5, %xmm1
    movdqa %xmm0, %xmm2
    punpckldq %xmm1, %xmm0
    punpckhbw %xmm1, %xmm2
    pshufd $0x1b, %xmm0, %xmm3
    punpcklwd %xmm2, %xmm3
    movdqu %xmm0, 32(%rdi)
    movdqu %xmm2, 48(%rdi)
    movdqu %xmm3, 64(%rdi)
    pcmpeqd %xmm1, %xmm0
    pcmpgtb %xmm2, %xmm1
    movdqu %xmm0, 128(%rdi)
    movdqu %xmm1, 144(%rdi)
    maxsd %xmm2, %xmm3
    minss %xmm0, %xmm2
    movdqu %xmm3, 160(%rdi)
    movdqu %xmm2, 176(%rdi)
    mov $-1, %rcx
    btc %rcx, 160(%rdi)
    setc 190(%rdi)
    btsl $13, 168(%rdi)
    btrq $61, 144(%rdi)
    mov (%rdi), %rax
    bswap %rax
    mov 8(%rdi), %ecx
    stc
    rol %cl, %rax
    setc 80(%rdi)
    ror $1, %eax
    seto 81(%rdi)
    rol $8, %al
    setc 82(%rdi)
    lea 112(%rdi), %rdi
    mov $3, %ecx
    std
    rep stosq
    cld
    mov $2, %ecx
    rep stosl
    ret
