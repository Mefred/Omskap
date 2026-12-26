.global _start
_start:
    mov 8(%rdi),%eax
    mov 12(%rdi),%edx
    lock cmpxchg %edx,(%rdi)
    setz 32(%rdi)
    setc 33(%rdi)
    mov %eax,36(%rdi)
    lock xadd %rdx,16(%rdi)
    seto 34(%rdi)
    mov %rdx,40(%rdi)
    xchg %al,4(%rdi)
    lock xor %al,5(%rdi)
    lock andw $-8,6(%rdi)
    lock orq $4,8(%rdi)
    lock addl $7,24(%rdi)
    lock subl $11,28(%rdi)
    lock incb 7(%rdi)
    lock decw 10(%rdi)
    setc 35(%rdi)
    mov (%rdi),%rax
    lock cmpxchg %rdx,(%rdi)
    setz 48(%rdi)
    ret
