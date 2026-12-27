.global _start
_start:
    lea table(%rip),%rdx
    test %esi,%esi
    jne alternate
    movslq (%rdx,%rdi,4),%rax
    add %rdx,%rax
    jmp *%rax
alternate:
    lea next_table(%rip),%rdx
    movslq (%rdx,%rdi,4),%rax
    add %rdx,%rax
    jmp *%rax
one: mov $13,%eax
     ret
two: mov $29,%eax
     ret
three: mov $42,%eax
       ret
four: mov $53,%eax
      ret
.section .rodata
.p2align 2
table:
    .long one-table,two-table
next_table:
    .long three-next_table,four-next_table
