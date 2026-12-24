.text
helper:
 mov %edi,%eax
 add $5,%eax
 ret
 .balign 32
wrapper:
 call helper
 ret
 .balign 32
.global _start
_start:
 test %edi,%edi
 jne nonzero
 mov $77,%eax
 ret
nonzero:
 call wrapper
 ret
