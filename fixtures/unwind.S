// No calls or symbols survive linking. The second function is only
// discoverable through its frame record.
.text
.global _start
_start:
#ifndef PE
 .cfi_startproc
#endif
 ret
#ifndef PE
 .cfi_endproc
#endif
hidden:
#ifndef PE
 .cfi_startproc
#endif
 mov %edi,%eax
 add $5,%eax
 ret
#ifdef PE
// GNU i386pep places .text at RVA 0x1000. Keep the unwind info
// with the code so section order cannot change its RVA.
 .balign 4
info:
 .byte 1,0,0,0
.section .pdata,"a"
 .long 0x1000 + (hidden-_start),0x1007,0x1000 + (info-_start)
#else
 .cfi_endproc
#endif
