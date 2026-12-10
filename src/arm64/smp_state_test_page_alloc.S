// SPDX-License-Identifier: Apache-2.0
// Test-only replacement for k18_page_alloc. Returned addresses are recorded but
// never mapped or dereferenced by the state initializer test.
    .text
    .p2align 2
    .global k18_page_alloc
    .type k18_page_alloc,%function
k18_page_alloc:
    adrp    x9, k18_smp_test_alloc_calls
    add     x9, x9, :lo12:k18_smp_test_alloc_calls
    ldr     w10, [x9]
    cmp     w10, #0
    b.ne    1f
    cmp     x0, #16
    b.ne    .Lbad
    cmp     x1, #1
    b.ne    .Lbad
    mov     x12, #1
    lsl     x12, x12, #39
    cmp     x2, x12
    b.ne    .Lbad
    mov     x11, #0x41000000
    b       2f
1:  cmp     w10, #1
    b.ne    .Lbad
    cmp     x0, #1
    b.ne    .Lbad
    cmp     x1, #1
    b.ne    .Lbad
    mov     x12, #1
    lsl     x12, x12, #39
    cmp     x2, x12
    b.ne    .Lbad
    mov     x11, #0x42000000
2:  add     w10, w10, #1
    str     w10, [x9]
    mov     x0, x11
    ret
.Lbad:
    adrp    x12, k18_smp_test_alloc_bad
    add     x12, x12, :lo12:k18_smp_test_alloc_bad
    mov     w13, #1
    str     w13, [x12]
    mov     x0, xzr
    ret

    .section .bss,"aw",%nobits
    .balign 8
    .global k18_smp_test_alloc_calls
k18_smp_test_alloc_calls:
    .word 0
    .global k18_smp_test_alloc_bad
k18_smp_test_alloc_bad:
    .word 0
