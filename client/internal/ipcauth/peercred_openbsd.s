//go:build amd64 || arm64

#include "textflag.h"

TEXT libc_getpeereid_trampoline<>(SB),NOSPLIT,$0-0
	JMP	libc_getpeereid(SB)
GLOBL	·libc_getpeereid_trampoline_addr(SB), RODATA, $8
DATA	·libc_getpeereid_trampoline_addr(SB)/8, $libc_getpeereid_trampoline<>(SB)
