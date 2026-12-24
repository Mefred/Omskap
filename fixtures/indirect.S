.global _start
_start:
 lea helper(%rip),%rax
 test %edi,%edi
 jz invoke
 add $1,%edi
invoke:
 call *%rax
 ret
helper:
 lea 7(%rdi,%rdi,2),%eax
 ret
