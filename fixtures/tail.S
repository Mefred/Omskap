.text
.global _start
_start:
    .cfi_startproc
    test %edi,%edi
    je zero
    add $4,%edi
    jmp helper
    .cfi_endproc
zero:
    .cfi_startproc
    mov $17,%eax
    ret
    .cfi_endproc
helper:
    .cfi_startproc
    lea 5(%rdi),%eax
    ret
    .cfi_endproc
