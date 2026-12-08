#include "ecdsa_der_abi.inc"
#include "ecdsa_der_vectors.inc"

.section .text.boot,"ax"
.balign 4
.global _start
_start:
    msr daifset, #15
    ldr x9, =stack_top
    mov sp, x9
    ldr x19, =der_case_table
    ldr x20, =der_case_table_end
.Lcase:
    cmp x19, x20
    b.hs .Lunaligned
    ldr x21, [x19, #0]         // raw
    ldr x22, [x19, #8]         // capacity
    ldr x23, [x19, #16]        // expected status
    ldr x24, [x19, #24]        // expected length
    ldr x25, [x19, #32]        // expected DER
    ldr x26, =outbuf
    ldr x27, =length
    mov x9, #0
.Lfill:
    cmp x9, #72
    b.hs .Lfill_done
    mov w10, #0xa5
    strb w10, [x26, x9]
    add x9, x9, #1
    b .Lfill
.Lfill_done:
    movz x9, #0x1122
    movk x9, #0x3344, lsl #16
    movk x9, #0x5566, lsl #32
    movk x9, #0x7788, lsl #48
    str x9, [x27]
    mov x0, x21
    mov x1, x26
    mov x2, x22
    mov x3, x27
    bl k18_ecdsa_der_encode
    cmp x0, x23
    b.ne .Lfail
    cmp x23, #K18_ECDSA_DER_OK
    b.ne .Lcheck_untouched
    ldr x9, [x27]
    cmp x9, x24
    b.ne .Lfail
    mov x10, #0
.Lcheck_encoded:
    cmp x10, x24
    b.hs .Lcheck_tail
    ldrb w11, [x26, x10]
    ldrb w12, [x25, x10]
    cmp w11, w12
    b.ne .Lfail
    add x10, x10, #1
    b .Lcheck_encoded
.Lcheck_tail:
    cmp x10, #72
    b.hs .Lnext
    mov w11, #0xa5
    ldrb w12, [x26, x10]
    cmp w11, w12
    b.ne .Lfail
    add x10, x10, #1
    b .Lcheck_tail
.Lcheck_untouched:
    ldr x9, [x27]
    movz x10, #0x1122
    movk x10, #0x3344, lsl #16
    movk x10, #0x5566, lsl #32
    movk x10, #0x7788, lsl #48
    cmp x9, x10
    b.ne .Lfail
    mov x10, #0
.Lcheck_error_output:
    cmp x10, #72
    b.hs .Lnext
    mov w11, #0xa5
    ldrb w12, [x26, x10]
    cmp w11, w12
    b.ne .Lfail
    add x10, x10, #1
    b .Lcheck_error_output
.Lnext:
    add x19, x19, #40
    b .Lcase

// Exercise both byte-string pointers at unaligned addresses.
.Lunaligned:
    ldr x9, =der_case_raw
    ldr x10, =unaligned_raw
    add x10, x10, #1
    mov x11, #0
.Lcopy_unaligned:
    cmp x11, #64
    b.hs .Lcopy_unaligned_done
    ldrb w12, [x9, x11]
    strb w12, [x10, x11]
    add x11, x11, #1
    b .Lcopy_unaligned
.Lcopy_unaligned_done:
    ldr x19, =outbuf
    add x19, x19, #1
    mov x9, #0
.Lfill_unaligned:
    cmp x9, #72
    b.hs .Lfill_unaligned_done
    mov w10, #0xa5
    strb w10, [x19, x9]
    add x9, x9, #1
    b .Lfill_unaligned
.Lfill_unaligned_done:
    ldr x9, =0x7788556633441122
    ldr x20, =length
    str x9, [x20]
    ldr x0, =unaligned_raw
    add x0, x0, #1
    mov x1, x19
    mov x2, #72
    mov x3, x20
    bl k18_ecdsa_der_encode
    cbnz x0, .Lfail
    ldr x9, [x20]
    cmp x9, #8
    b.ne .Lfail
    ldr x25, =der_expected_0
    mov x10, #0
.Lcompare_unaligned:
    cmp x10, #8
    b.hs .Linvalid_cases
    ldrb w11, [x19, x10]
    ldrb w12, [x25, x10]
    cmp w11, w12
    b.ne .Lfail
    add x10, x10, #1
    b .Lcompare_unaligned

// Pointer-validation cases use known mapped buffers except the deliberately
// wrapping pointers; every invalid call must return before any write.
.Linvalid_cases:
    ldr x19, =outbuf
    ldr x20, =length
    ldr x21, =der_case_raw
    mov x9, #0
.Linvalid_fill:
    cmp x9, #72
    b.hs .Linvalid_fill_done
    mov w10, #0xa5
    strb w10, [x19, x9]
    add x9, x9, #1
    b .Linvalid_fill
.Linvalid_fill_done:
    movz x9, #0x1122
    movk x9, #0x3344, lsl #16
    movk x9, #0x5566, lsl #32
    movk x9, #0x7788, lsl #48
    str x9, [x20]
    // null input
    mov x0, #0
    mov x1, x19
    mov x2, #72
    mov x3, x20
    bl k18_ecdsa_der_encode
    cmp x0, #K18_ECDSA_DER_ARGUMENT
    b.ne .Lfail
    // length result overlapping input.
    mov x0, x21
    mov x1, x19
    mov x2, #72
    mov x3, x21
    bl k18_ecdsa_der_encode
    cmp x0, #K18_ECDSA_DER_ARGUMENT
    b.ne .Lfail
    // output and length spans overlapping.
    mov x0, x21
    mov x1, x19
    mov x2, #72
    mov x3, x19
    bl k18_ecdsa_der_encode
    cmp x0, #K18_ECDSA_DER_ARGUMENT
    b.ne .Lfail
    // null output
    mov x0, x21
    mov x1, #0
    mov x2, #72
    mov x3, x20
    bl k18_ecdsa_der_encode
    cmp x0, #K18_ECDSA_DER_ARGUMENT
    b.ne .Lfail
    // null length
    mov x0, x21
    mov x1, x19
    mov x2, #72
    mov x3, #0
    bl k18_ecdsa_der_encode
    cmp x0, #K18_ECDSA_DER_ARGUMENT
    b.ne .Lfail
    // overlarge capacity
    mov x0, x21
    mov x1, x19
    mov x2, #73
    mov x3, x20
    bl k18_ecdsa_der_encode
    cmp x0, #K18_ECDSA_DER_ARGUMENT
    b.ne .Lfail
    // unaligned length pointer
    mov x0, x21
    mov x1, x19
    mov x2, #72
    add x3, x20, #1
    bl k18_ecdsa_der_encode
    cmp x0, #K18_ECDSA_DER_ARGUMENT
    b.ne .Lfail
    // wrapping input, output and length spans
    mov x0, #0xffffffffffffffe0
    mov x1, x19
    mov x2, #72
    mov x3, x20
    bl k18_ecdsa_der_encode
    cmp x0, #K18_ECDSA_DER_ARGUMENT
    b.ne .Lfail
    mov x0, x21
    mov x1, #0xfffffffffffffff0
    mov x2, #72
    mov x3, x20
    bl k18_ecdsa_der_encode
    cmp x0, #K18_ECDSA_DER_ARGUMENT
    b.ne .Lfail
    mov x0, x21
    mov x1, x19
    mov x2, #72
    mov x3, #0xfffffffffffffff8
    bl k18_ecdsa_der_encode
    cmp x0, #K18_ECDSA_DER_ARGUMENT
    b.ne .Lfail
    // input/output overlap; no output or result writes
    ldr x0, =der_case_raw
    mov x1, x0
    mov x2, #72
    mov x3, x20
    bl k18_ecdsa_der_encode
    cmp x0, #K18_ECDSA_DER_ARGUMENT
    b.ne .Lfail
    // All invalid cases must preserve output and the valid length result.
    ldr x9, [x20]
    movz x10, #0x1122
    movk x10, #0x3344, lsl #16
    movk x10, #0x5566, lsl #32
    movk x10, #0x7788, lsl #48
    cmp x9, x10
    b.ne .Lfail
    mov x9, #0
.Linvalid_check:
    cmp x9, #72
    b.hs .Lpass
    mov w10, #0xa5
    ldrb w11, [x19, x9]
    cmp w10, w11
    b.ne .Lfail
    add x9, x9, #1
    b .Linvalid_check
.Lpass:
    ldr x0, =der_pass_message
    bl .Lwrite0
    mov x0, #0x20
    ldr x1, =exit_success
    hlt #0xf000
.Lwrite0:
    mov x1, x0
    mov x0, #4
    hlt #0xf000
    ret
.Lfail:
    ldr x0, =der_fail_message
    bl .Lwrite0
    mov x0, #0x20
    ldr x1, =exit_failure
    hlt #0xf000

.section .rodata.der_messages,"a"
der_pass_message: .asciz "DER_MODEL_PASS"
der_fail_message: .asciz "DER_MODEL_FAIL\n"
exit_success: .xword 0x20026,0
exit_failure: .xword 0x20026,1

.section .bss,"aw",%nobits
.balign 16
stack: .skip 4096
stack_top:
.balign 8
outbuf: .skip 80
length: .quad 0
unaligned_raw: .skip 80
