.global _start
_start:
    lea chosen(%rip),%rax
    lea alternative(%rip),%rdx
    test %edi,%edi
    cmovne %rdx,%rax
    push %rax
    pop %rcx
    jmp *%rcx
chosen:
    mov $7,%eax
    ret
alternative:
    lea 8(%rdi),%eax
    ret
