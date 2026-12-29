#include "textflag.h"

TEXT libc_getpeereid_trampoline<>(SB),NOSPLIT,$0-0
	JMP	libc_getpeereid(SB)
GLOBL	·libc_getpeereid_trampoline_addr(SB), RODATA, $4
DATA	·libc_getpeereid_trampoline_addr(SB)/4, $libc_getpeereid_trampoline<>(SB)
