# Stripped, libc-free Linux stream copier. Accept stdin or a list of files.
.global _start
_start:
    mov (%rsp), %r12
    lea 16(%rsp), %r13
    xor %r14d,%r14d
    dec %r12
    jnz next_file
    xor %ebx,%ebx
    call copy
    jmp done
next_file:
    mov (%r13), %rsi
    mov $-100,%edi
    xor %edx,%edx
    mov $257,%eax
    syscall
    test %rax,%rax
    js failed
    mov %eax,%ebx
    call copy
    mov %ebx,%edi
    mov $3,%eax
    syscall
    jmp advance
failed:
    neg %eax
    mov %eax,%r14d
advance:
    add $8,%r13
    dec %r12
    jnz next_file
done:
    mov %r14d,%edi
    mov $231,%eax
    syscall
copy:
    mov %ebx,%edi
    lea buffer(%rip),%rsi
    mov $4096,%edx
    xor %eax,%eax
    syscall
    test %rax,%rax
    jle finish
    mov %rax,%rdx
    mov $1,%edi
    mov $1,%eax
    syscall
    cmp %rdx,%rax
    je copy
    mov $1,%r14d
finish:
    ret
.bss
.balign 16
buffer: .skip 4096
