.global _start
_start:
 mov %edi,%eax
 add $-1,%eax
 imul $3,%eax,%eax
 add $3,%eax
 xor $17,%eax
 add $1,%eax
 imul $-1,%eax,%eax
 add $2,%eax
 ret
