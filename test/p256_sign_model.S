#include "p256_abi.inc"
#include "rng_abi.inc"

.section .text.boot,"ax"
.balign 4
.global _start
_start:
    msr daifset, #15
    ldr x9, =stack_top
    mov sp, x9
    ldr x9, =rng_fail_index
    mov x10, #-1
    str x10, [x9]

    // Copy inputs one byte late so every public byte-string API is exercised unaligned.
    ldr x0, =p256_sign_hash_vector
    ldr x1, =sign_hash_buf
    add x1, x1, #1
    mov x2, #32
    bl .Lcopy
    ldr x0, =p256_sign_d_vector
    ldr x1, =sign_d_buf
    add x1, x1, #1
    mov x2, #32
    bl .Lcopy
    ldr x0, =p256_sign_k_vector
    ldr x1, =sign_k_buf
    add x1, x1, #1
    mov x2, #32
    bl .Lcopy
    ldr x9, =sign_output
    add x9, x9, #1
    mov w10, #0x5a
    mov x11, #0
.Lfill_explicit:
    strb w10, [x9, x11]
    add x11, x11, #1
    cmp x11, #64
    b.lo .Lfill_explicit

    ldr x0, =sign_hash_buf
    add x0, x0, #1
    ldr x1, =sign_d_buf
    add x1, x1, #1
    ldr x2, =sign_k_buf
    add x2, x2, #1
    ldr x3, =sign_output
    add x3, x3, #1
    bl k18_p256_sign_with_nonce
    cbnz x0, .Lfail_explicit_status
    ldr x0, =sign_output
    add x0, x0, #1
    ldr x1, =p256_sign_expected
    mov x2, #64
    bl .Lcompare
    cbnz x0, .Lfail_signature

    // Invalid private scalars and explicit nonces are rejected without
    // changing the caller's signature buffer.
    ldr x0, =p256_sign_zero
    ldr x1, =p256_sign_k_vector
    bl .Lcheck_invalid_explicit
    cbnz x0, .Lfail_range_preserve
    ldr x0, =p256_sign_order
    ldr x1, =p256_sign_k_vector
    bl .Lcheck_invalid_explicit
    cbnz x0, .Lfail_range_preserve
    ldr x0, =p256_sign_d_vector
    ldr x1, =p256_sign_zero
    bl .Lcheck_invalid_explicit
    cbnz x0, .Lfail_range_preserve
    ldr x0, =p256_sign_d_vector
    ldr x1, =p256_sign_order
    bl .Lcheck_invalid_explicit
    cbnz x0, .Lfail_range_preserve

    // Reject overlapping output spans and address wrap before any access.
    ldr x0, =p256_sign_hash_vector
    ldr x1, =p256_sign_d_vector
    ldr x2, =p256_sign_k_vector
    add x3, x0, #16
    bl k18_p256_sign_with_nonce
    cmp x0, #K18_P256_ARGUMENT
    b.ne .Lfail_argument
    ldr x0, =p256_sign_hash_vector
    ldr x1, =p256_sign_d_vector
    ldr x2, =p256_sign_k_vector
    add x3, x1, #16
    bl k18_p256_sign_with_nonce
    cmp x0, #K18_P256_ARGUMENT
    b.ne .Lfail_argument
    mov x0, #-16
    ldr x1, =p256_sign_d_vector
    ldr x2, =p256_sign_k_vector
    ldr x3, =sign_output
    bl k18_p256_sign_with_nonce
    cmp x0, #K18_P256_ARGUMENT
    b.ne .Lfail_argument

    // Production API: candidate 0=0, candidate 1=n, candidate 2=RFC nonce.
    ldr x0, =p256_sign_rng_stream
    ldr x1, =rng_stream
    mov x2, #256
    bl .Lcopy
    ldr x9, =rng_call_count
    str xzr, [x9]
    ldr x9, =rng_fail_index
    mov x10, #-1
    str x10, [x9]
    ldr x0, =sign_hash_buf
    add x0, x0, #1
    ldr x1, =sign_d_buf
    add x1, x1, #1
    ldr x2, =sign_output
    bl k18_p256_sign_hash
    cbnz x0, .Lfail_production_status
    ldr x9, =rng_call_count
    ldr x10, [x9]
    cmp x10, #4
    b.ne .Lfail_rng_calls
    ldr x0, =sign_output
    ldr x1, =p256_sign_expected
    mov x2, #64
    bl .Lcompare
    cbnz x0, .Lfail_signature

    // Every one of the four fixed-size RNG calls must fail closed and zero output.
    mov x20, #0
.Lrng_failure_loop:
    cmp x20, #4
    b.hs .Lall_invalid
    ldr x9, =rng_call_count
    str xzr, [x9]
    ldr x9, =rng_fail_index
    str x20, [x9]
    ldr x9, =sign_output
    mov w10, #0x5a
    mov x11, #0
.Lfill_rng_failure:
    strb w10, [x9, x11]
    add x11, x11, #1
    cmp x11, #64
    b.lo .Lfill_rng_failure
    ldr x0, =sign_hash_buf
    add x0, x0, #1
    ldr x1, =sign_d_buf
    add x1, x1, #1
    ldr x2, =sign_output
    bl k18_p256_sign_hash
    cmp x0, #K18_P256_RNG
    b.ne .Lfail_rng_status
    ldr x9, =rng_call_count
    ldr x10, [x9]
    add x11, x20, #1
    cmp x10, x11
    b.ne .Lfail_rng_calls
    ldr x0, =sign_output
    mov x1, #64
    bl .Lcheck_zero
    cbnz x0, .Lfail_rng_wipe
    add x20, x20, #1
    b .Lrng_failure_loop

.Lall_invalid:
    // Eight zero candidates are consumed in four calls; failure clears output.
    ldr x0, =p256_sign_invalid_stream
    ldr x1, =rng_stream
    mov x2, #256
    bl .Lcopy
    ldr x9, =rng_call_count
    str xzr, [x9]
    ldr x9, =rng_fail_index
    mov x10, #-1
    str x10, [x9]
    ldr x9, =sign_output
    mov w10, #0x5a
    mov x11, #0
.Lfill_invalid:
    strb w10, [x9, x11]
    add x11, x11, #1
    cmp x11, #64
    b.lo .Lfill_invalid
    ldr x0, =sign_hash_buf
    add x0, x0, #1
    ldr x1, =sign_d_buf
    add x1, x1, #1
    ldr x2, =sign_output
    bl k18_p256_sign_hash
    cmp x0, #K18_P256_RANGE
    b.ne .Lfail_invalid_status
    ldr x9, =rng_call_count
    ldr x10, [x9]
    cmp x10, #4
    b.ne .Lfail_rng_calls
    ldr x0, =sign_output
    mov x1, #64
    bl .Lcheck_zero
    cbnz x0, .Lfail_rng_wipe

    ldr x0, =pass_message
    bl .Lwrite0
    mov x0, #0x20
    ldr x1, =exit_success
    hlt #0xf000
1:  wfe
    b 1b

.Lcopy:
    mov x3, #0
.Lcopy_loop:
    cmp x3, x2
    b.hs .Lcopy_done
    ldrb w4, [x0, x3]
    strb w4, [x1, x3]
    add x3, x3, #1
    b .Lcopy_loop
.Lcopy_done:
    ret

.Lcompare:
    mov x3, #0
.Lcompare_loop:
    cmp x3, x2
    b.hs .Lcompare_done
    ldrb w4, [x0, x3]
    ldrb w5, [x1, x3]
    cmp w4, w5
    b.ne .Lcompare_bad
    add x3, x3, #1
    b .Lcompare_loop
.Lcompare_bad:
    mov x0, #1
    ret
.Lcompare_done:
    mov x0, #0
    ret

.Lcheck_zero:
    mov x2, #0
    mov x3, #0
.Lzero_loop:
    cmp x3, x1
    b.hs .Lzero_done
    ldrb w4, [x0, x3]
    orr x2, x2, x4
    add x3, x3, #1
    b .Lzero_loop
.Lzero_done:
    cmp x2, #0
    cset x0, ne
    ret

.Lcheck_invalid_explicit:
    stp x19, x20, [sp, #-32]!
    stp x21, x30, [sp, #16]
    mov x19, x0
    mov x20, x1
    ldr x9, =sign_output
    add x9, x9, #1
    mov w10, #0x5a
    mov x11, #0
.Linvalid_fill:
    strb w10, [x9, x11]
    add x11, x11, #1
    cmp x11, #64
    b.lo .Linvalid_fill
    // Copy operands into unaligned buffers before calling the API.
    mov x0, x19
    ldr x1, =sign_d_buf
    add x1, x1, #1
    mov x2, #32
    bl .Lcopy
    mov x0, x20
    ldr x1, =sign_k_buf
    add x1, x1, #1
    mov x2, #32
    bl .Lcopy
    ldr x0, =p256_sign_hash_vector
    ldr x1, =sign_d_buf
    add x1, x1, #1
    ldr x2, =sign_k_buf
    add x2, x2, #1
    ldr x3, =sign_output
    add x3, x3, #1
    bl k18_p256_sign_with_nonce
    cmp x0, #K18_P256_RANGE
    b.ne .Linvalid_bad
    ldr x0, =sign_output
    add x0, x0, #1
    mov x1, #64
    mov x2, #0x5a
    mov x3, #0
.Linvalid_check:
    cmp x3, x1
    b.hs .Linvalid_good
    ldrb w4, [x0, x3]
    cmp w4, w2
    b.ne .Linvalid_bad
    add x3, x3, #1
    b .Linvalid_check
.Linvalid_bad:
    mov x0, #1
    ldp x21, x30, [sp, #16]
    ldp x19, x20, [sp], #32
    ret
.Linvalid_good:
    mov x0, #0
    ldp x21, x30, [sp, #16]
    ldp x19, x20, [sp], #32
    ret

.Lfail_explicit_status: ldr x0, =msg_explicit_status; b .Lfail
.Lfail_production_status: ldr x0, =msg_production_status; b .Lfail
.Lfail_signature:
    ldr x0, =msg_actual
    bl .Lwrite0
    ldr x0, =sign_output
    add x0, x0, #1
    mov x1, #64
    bl .Lprint_hex
    ldr x0, =msg_expected
    bl .Lwrite0
    ldr x0, =p256_sign_expected
    mov x1, #64
    bl .Lprint_hex
    ldr x0, =msg_signature
    b .Lfail
.Lfail_rng_status: ldr x0, =msg_rng_status; b .Lfail
.Lfail_rng_calls: ldr x0, =msg_rng_calls; b .Lfail
.Lfail_rng_wipe: ldr x0, =msg_rng_wipe; b .Lfail
.Lfail_invalid_status: ldr x0, =msg_invalid_status; b .Lfail
.Lfail_range_preserve: ldr x0, =msg_range_preserve; b .Lfail
.Lfail_argument: ldr x0, =msg_argument; b .Lfail
.Lfail:
    bl .Lwrite0
    mov x0, #0x20
    ldr x1, =exit_failure
    hlt #0xf000
2:  wfe
    b 2b
.Lwrite0:
    mov x1, x0
    mov x0, #4
    hlt #0xf000
    ret

.Lprint_hex:
    ldr x16, =hex_digits
    ldr x17, =hex_output
    mov x12, #0
.Lprint_hex_loop:
    cmp x12, x1
    b.hs .Lprint_hex_done
    ldrb w13, [x0, x12]
    lsr w14, w13, #4
    and w15, w13, #15
    ldrb w14, [x16, w14, uxtw]
    ldrb w15, [x16, w15, uxtw]
    lsl x18, x12, #1
    strb w14, [x17, x18]
    add x18, x18, #1
    strb w15, [x17, x18]
    add x12, x12, #1
    b .Lprint_hex_loop
.Lprint_hex_done:
    lsl x18, x12, #1
    strb wzr, [x17, x18]
    mov x0, x17
    b .Lwrite0

// Test-only RNG stand-in. Each call consumes exactly one 64-byte chunk.
.global k18_random_bytes
.type k18_random_bytes, %function
k18_random_bytes:
    ldr x9, =rng_call_count
    ldr x10, [x9]
    add x11, x10, #1
    str x11, [x9]
    ldr x9, =rng_fail_index
    ldr x9, [x9]
    cmp x10, x9
    b.eq .Lrng_stub_fail
    cmp x1, #64
    b.ne .Lrng_stub_fail
    ldr x9, =rng_stream
    add x9, x9, x10, lsl #6
    mov x11, #0
.Lrng_stub_copy:
    ldrb w12, [x9, x11]
    strb w12, [x0, x11]
    add x11, x11, #1
    cmp x11, #64
    b.lo .Lrng_stub_copy
    mov x0, #K18_RNG_OK
    ret
.Lrng_stub_fail:
    mov x0, #K18_RNG_SOURCE
    ret
.size k18_random_bytes, .-k18_random_bytes

.section .rodata.p256_sign_msg,"a"
pass_message: .asciz "P256_SIGN_MODEL_PASS\n"
msg_explicit_status: .asciz "P256_SIGN_FAIL_EXPLICIT_STATUS\n"
msg_production_status: .asciz "P256_SIGN_FAIL_PRODUCTION_STATUS\n"
msg_signature: .asciz "P256_SIGN_FAIL_SIGNATURE\n"
msg_rng_status: .asciz "P256_SIGN_FAIL_RNG_STATUS\n"
msg_rng_calls: .asciz "P256_SIGN_FAIL_RNG_CALL_COUNT\n"
msg_rng_wipe: .asciz "P256_SIGN_FAIL_RNG_WIPE\n"
msg_invalid_status: .asciz "P256_SIGN_FAIL_INVALID_STATUS\n"
msg_range_preserve: .asciz "P256_SIGN_FAIL_RANGE_OUTPUT_PRESERVE\n"
msg_argument: .asciz "P256_SIGN_FAIL_ARGUMENT\n"
msg_actual: .asciz "ACTUAL="
msg_expected: .asciz "EXPECTED="
hex_digits: .ascii "0123456789abcdef"
exit_success: .xword 0x20026, 0
exit_failure: .xword 0x20026, 1

.section .bss
.balign 16
sign_hash_buf: .space 40
sign_d_buf: .space 40
sign_k_buf: .space 40
sign_output: .space 72
rng_stream: .space 256
drbg_scratch: .space 512
hex_output: .space 130
.balign 8
rng_call_count: .xword 0
rng_fail_index: .space 8
.balign 16
stack: .space 65536
stack_top:

.include "p256_sign_vectors.inc"
