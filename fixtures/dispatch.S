.global _start
_start:
 test %edi,%edi
 lea plus(%rip),%rax
 lea minus(%rip),%rdx
 cmovne %rdx,%rax
 push %rax
 pop %rax
 call *%rax
 ret
plus:
 lea 1(%rdi),%eax
 ret
minus:
 lea -1(%rdi),%eax
 ret
