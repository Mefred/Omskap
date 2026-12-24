.global _start
_start:
 mov $9,%edi
 call adjust
 mov %eax,%edi
 mov $60,%eax
 syscall
adjust:
 test %edi,%edi
 je zero
 call score
 ret
zero:
 xor %eax,%eax
 ret
score:
 mov %edi,%eax
 imul $3,%eax,%eax
 add $7,%eax
 ret
