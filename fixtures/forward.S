# SysV callbacks cross two function boundaries, ending in an indirect
# call followed by a sibling jump through a saved register.
.global _start
_start:
    .cfi_startproc
    lea up(%rip),%rsi
    call relay
    lea down(%rip),%rsi
    call relay
    ret
    .cfi_endproc
relay:
    .cfi_startproc
    mov %rsi,%rdx
    jmp apply
    .cfi_endproc
apply:
    .cfi_startproc
    push %rbx
    mov %rdx,%rbx
    call *%rbx
    mov %eax,%edi
    mov %rbx,%rax
    pop %rbx
    jmp *%rax
    .cfi_endproc
up:
    .cfi_startproc
    lea 1(%rdi),%eax
    ret
    .cfi_endproc
down:
    .cfi_startproc
    lea -1(%rdi),%eax
    ret
    .cfi_endproc
