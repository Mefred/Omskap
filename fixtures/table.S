.global _start
.text
_start:
    and $3,%edi
    call *handlers(,%rdi,8)
    add values(,%rdi,4),%eax
    ret
first:
    lea 1(%rdi),%eax
    ret
second:
    lea 10(%rdi),%eax
    ret
.section .rodata
.p2align 3
handlers:
    .quad first, second, second, first
values:
    .long 11,22,33,44
