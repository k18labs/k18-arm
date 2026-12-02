.arch armv8.5-a+rng
.text
.p2align 2

.global arm_rndr_supported
#if defined(__ELF__)
.type arm_rndr_supported, %function
#endif
arm_rndr_supported:
    mrs     x0, ID_AA64ISAR0_EL1
    ubfx    x0, x0, #60, #4
    cmp     x0, #0
    cset    w0, ne
    ret
#if defined(__ELF__)
.size arm_rndr_supported, .-arm_rndr_supported
#endif

.p2align 2
.global arm_rndr_read
#if defined(__ELF__)
.type arm_rndr_read, %function
#endif
arm_rndr_read:
    cbz     x0, .Lread_fail
    mrs     x1, ID_AA64ISAR0_EL1
    ubfx    x1, x1, #60, #4
    cbz     x1, .Lread_fail
    mrs     x1, RNDR
    /* RNDR succeeds with NZCV=0000; failure sets Z=1 (NZCV=0100). */
    cset    w2, ne
    cbz     w2, .Lread_fail
    str     x1, [x0]
    mov     w0, #1
    ret
.Lread_fail:
    cbz     x0, .Lread_return
    str     xzr, [x0]
.Lread_return:
    mov     w0, #0
    ret
#if defined(__ELF__)
.size arm_rndr_read, .-arm_rndr_read
#endif

#if defined(__ELF__)
.section .note.GNU-stack,"",%progbits
#endif
