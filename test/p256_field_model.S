#include "p256_abi.inc"
#include "rng_abi.inc"

// The field-only model never invokes signing. Provide a fail-closed RNG symbol
// so the linked production signer has no unresolved external dependency.
.section .text.p256_field_rng_stub,"ax"
.global k18_random_bytes
.type k18_random_bytes, %function
k18_random_bytes:
    mov x0, #K18_RNG_UNSUPPORTED
    ret
.size k18_random_bytes, .-k18_random_bytes

.section .text.boot,"ax"
.balign 4
.global _start
_start:
    msr daifset, #15
    ldr x9, =stack_top
    mov sp, x9
    stp x19, x20, [sp, #-16]!
    stp x21, x30, [sp, #-16]!
    ldr x19, =p256_vectors
    ldr x20, =p256_vector_count
    ldr x20, [x20]
1:
    cbz x20, 4f
    ldr x9, [x19], #8
    ldr x1, [x19], #8
    ldr x2, [x19], #8
    ldr x21, [x19], #8
    ldr x0, =actual
    blr x9
    cbnz x0, 3f
    ldr x0, =actual
    mov x1, x21
    mov x2, #32
    bl cmpbytes
    cbnz x0, 3f
    sub x20, x20, #1
    b 1b
4:
    // Overlap errors must return before writing the output sentinel.
    ldr x0, =actual
    ldr x1, =sentinel
    mov x2, #32
    bl copybytes
    ldr x0, =actual
    mov x1, x0
    ldr x2, =valid_b
    bl k18_p256_fp_add
    cmp x0, #K18_P256_ARGUMENT
    b.ne 3f
    ldr x0, =actual
    ldr x1, =sentinel
    mov x2, #32
    bl cmpbytes
    cbnz x0, 3f
    ldr x0, =actual
    mov x1, x0
    bl k18_p256_fp_inv
    cmp x0, #K18_P256_ARGUMENT
    b.ne 3f
    ldr x0, =actual
    ldr x1, =sentinel
    mov x2, #32
    bl cmpbytes
    cbnz x0, 3f
    ldr x0, =pass
    bl write0
    ldp x21, x30, [sp], #16
    ldp x19, x20, [sp], #16
    mov x0, #0x20
    ldr x1, =exit_ok
    hlt #0xf000
    b 5f
3:
    ldr x0, =fail
    bl write0
    mov x0, #0x20
    ldr x1, =exit_bad
    hlt #0xf000
5:  wfe
    b 5b
cmpbytes:
    mov x3, xzr
2:  cmp x3, x2
    b.hs 7f
    ldrb w4, [x0, x3]
    ldrb w5, [x1, x3]
    cmp w4, w5
    b.ne 6f
    add x3, x3, #1
    b 2b
6:  mov x0, #1
    ret
7:  mov x0, xzr
    ret
copybytes:
    mov x3, xzr
8:  cmp x3, x2
    b.hs 9f
    ldrb w4, [x1, x3]
    strb w4, [x0, x3]
    add x3, x3, #1
    b 8b
9:  mov x0, xzr
    ret
write0:
    mov x1, x0
    mov x0, #4
    hlt #0xf000
    ret

.section .rodata
pass: .asciz "P256_FIELD_PASS\n"
fail: .asciz "P256_FIELD_FAIL\n"
exit_ok: .xword 0x20026,0
exit_bad: .xword 0x20026,1
sentinel: .xword 0x1122334455667788, 0x99aabbccddeeff00
    .xword 0x0123456789abcdef, 0xfedcba9876543210
valid_b: .xword 1, 0, 0, 0
.include "p256_vectors.inc"

.section .bss
.balign 16
actual: .space 32
stack: .space 16384
stack_top:
