.global _start
_start:
    cmp $3,%edi
    ja other
    mov %edi,%edi
    lea table(%rip),%rdx
    movslq (%rdx,%rdi,4),%rax
    add %rdx,%rax
    jmp *%rax
one:    mov $13,%eax
        ret
two:    mov $29,%eax
        ret
three:  mov $42,%eax
        ret
other:  xor %eax,%eax
        ret
.section .rodata
.p2align 2
table:
    .long one-table, two-table, three-table, two-table
