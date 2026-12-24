.global _start
_start:
    mov %fs:40,%rax
    xor %gs:32,%rax
    ret
