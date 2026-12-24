.global _start
_start:
    mov %rdi,%rsi
    lea 4(%rdi),%rdi
    mov $3,%ecx
    rep movsl
    movdqa (%rdi),%xmm1
    movdqa -16(%rdi),%xmm0
    punpcklqdq %xmm1,%xmm0
    movdqa %xmm0,16(%rdi)
    lea 12(%rdi),%rsi
    add $16,%rdi
    std
    mov $3,%ecx
    rep movsl
    cld
    mov (%rdi),%eax
    or $1,%eax
    bsr %eax,%eax
    ret
