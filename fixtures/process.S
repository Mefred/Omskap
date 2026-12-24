.global _start
_start:
    mov $6,%ecx
    xor %edi,%edi
again:
    call mix
    dec %ecx
    jne again
    mov $231,%eax
    syscall
mix:
    lea 3(%rdi,%rcx,2),%edi
    ret
