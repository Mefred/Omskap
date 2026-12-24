.global _start
_start:
    mov $39,%eax
    syscall
    mov %eax,%edi
    mov $60,%eax
    syscall
