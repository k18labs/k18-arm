// SPDX-License-Identifier: Apache-2.0
// Modified by K18 ARM contributors in 2026.
#include "rng_abi.inc"

.section .text.boot,"ax"
.balign 4
.global _start
_start:
    msr daifset, #15
    ldr x9, =stack_top
    mov sp, x9

    // NIST CAVS 14.3 AES-128 no-DF COUNT=0 vector, second 512-bit Generate.
    mov w9, #1
    ldr x10, =test_feature
    str w9, [x10]
    mov w9, #0
    ldr x10, =source_mode
    str w9, [x10]
    bl k18_rng_init
    cbnz x0, fail_init

    ldr x0, =k18_rng_state
    ldr w9, [x0, #32]
    cmp w9, #1
    b.ne fail_state
    ldr x0, =k18_rng_state
    ldr x1, =instantiate_state
    mov x2, #32
    bl compare_bytes
    cbnz x0, fail_instantiate_vector
    ldr x0, =out
    mov x1, #64
    bl k18_random_bytes
    cbnz x0, fail_generate
    ldr x0, =k18_rng_state
    ldr x1, =first_generate_state
    mov x2, #32
    bl compare_bytes
    cbnz x0, fail_update_vector
    ldr x0, =out
    mov x1, #64
    bl k18_random_bytes
    cbnz x0, fail_generate
    ldr x0, =out
    ldr x1, =expected
    mov x2, #64
    bl compare_bytes
    cbnz x0, fail_vector
    ldr x9, =k18_rng_state
    ldr w9, [x9, #32]
    cmp w9, #3
    b.ne fail_state

    // Pre-fill the API's local AES block and verify the common success exit clears it.
    mov x24, sp
    sub x0, x24, #80
    mov x1, #16
    bl fill_out
    ldr x0, =out
    mov x1, #1
    bl k18_random_bytes
    cbnz x0, fail_generate
    sub x0, x24, #80
    mov x1, #16
    bl zero_bytes
    cbnz x0, fail_block_wipe

    // Reseed from a second NIST CAVS no-DF EntropyInput and compare Key,V
    // against an independent AES reference calculation of §10.2.1 Update.
    bl k18_rng_init
    cbnz x0, fail_init
    mov w9, #2
    ldr x10, =source_mode
    str w9, [x10]
    ldr x10, =source_calls
    str wzr, [x10]
    bl k18_rng_reseed
    cbnz x0, fail_reseed
    ldr x0, =k18_rng_state
    ldr x1, =reseed_state
    mov x2, #32
    bl compare_bytes
    cbnz x0, fail_reseed_vector
    ldr x9, =k18_rng_state
    ldr w9, [x9, #K18_RNG_RESEED_COUNTER]
    cmp w9, #1
    b.ne fail_reseed
    ldr x9, =source_calls
    ldr w9, [x9]
    cmp w9, #4
    b.ne fail_reseed
    mov w9, #0
    ldr x10, =source_mode
    str w9, [x10]
    ldr x10, =source_calls
    str wzr, [x10]
    bl k18_rng_init
    cbnz x0, fail_init

    // Output spans intersecting private state or seed material are rejected.
    ldr x0, =k18_rng_state
    mov x1, #1
    bl k18_random_bytes
    cmp x0, #K18_RNG_ARGUMENT
    b.ne fail_overlap
    ldr x0, =k18_rng_seed
    mov x1, #1
    bl k18_random_bytes
    cmp x0, #K18_RNG_ARGUMENT
    b.ne fail_overlap
    // A caller on one CPU cannot corrupt another CPU's reserved state either.
    ldr x0, =k18_rng_state
    add x0, x0, #K18_RNG_STATE_BYTES
    mov x1, #1
    bl k18_random_bytes
    cmp x0, #K18_RNG_ARGUMENT
    b.ne fail_overlap
    ldr x0, =k18_rng_seed
    add x0, x0, #32
    mov x1, #1
    bl k18_random_bytes
    cmp x0, #K18_RNG_ARGUMENT
    b.ne fail_overlap

    // Length rejects happen before touching the caller buffer or state.
    ldr x0, =out
    mov x1, #0
    bl k18_random_bytes
    cmp x0, #K18_RNG_LENGTH
    b.ne fail_length
    ldr x0, =out
    mov x1, #64
    bl fill_out
    ldr x0, =out
    mov x1, #65
    bl k18_random_bytes
    cmp x0, #K18_RNG_LENGTH
    b.ne fail_length
    ldr x0, =out
    bl out_is_a5
    cbnz x0, fail_length
    mov x0, #-16
    mov x1, #64
    bl k18_random_bytes
    cmp x0, #K18_RNG_ARGUMENT
    b.ne fail_length
    ldr x0, =out
    mov x1, #64
    bl fill_out
    ldr x0, =out
    mov x1, #0
    bl k18_random_bytes
    ldr x0, =out
    bl out_is_a5
    cbnz x0, fail_length

    // Request 64 uses existing state; request 65 reseeds first (provider call count 2).
    mov x19, #0
.Lboundary:
    ldr x0, =out
    mov x1, #1
    bl k18_random_bytes
    cbnz x0, fail_boundary
    add x19, x19, #1
    cmp x19, #63
    b.lo .Lboundary
    ldr x9, =source_calls
    ldr w9, [x9]
    cmp w9, #4
    b.ne fail_boundary
    ldr x0, =out
    mov x1, #1
    bl k18_random_bytes
    cbnz x0, fail_boundary
    ldr x9, =source_calls
    ldr w9, [x9]
    cmp w9, #4
    b.ne fail_boundary
    ldr x0, =out
    mov x1, #1
    bl k18_random_bytes
    cbnz x0, fail_boundary
    ldr x9, =source_calls
    ldr w9, [x9]
    cmp w9, #8
    b.ne fail_boundary
    ldr x9, =k18_rng_state
    ldr w9, [x9, #32]
    cmp w9, #2
    b.ne fail_boundary

    // Reinitialize, force entropy failure at reseed, and require state/seed/output wipe.
    bl k18_rng_init
    cbnz x0, fail_init
    mov w9, #1
    ldr x10, =source_mode
    str w9, [x10]
    ldr x10, =k18_rng_state
    mov w9, #65
    str w9, [x10, #K18_RNG_RESEED_COUNTER]
    mov x24, sp
    sub x0, x24, #80
    mov x1, #16
    bl fill_out
    ldr x0, =out
    mov x1, #64
    bl fill_out
    ldr x0, =out
    mov x1, #1
    bl k18_random_bytes
    cmp x0, #K18_RNG_SOURCE
    b.ne fail_wipe_status
    sub x0, x24, #80
    mov x1, #16
    bl zero_bytes
    cbnz x0, fail_block_wipe
    ldr x0, =out
    mov x1, #1
    bl zero_bytes
    cbnz x0, fail_wipe_output
    ldr x0, =k18_rng_state
    mov x1, #40
    bl zero_bytes
    cbnz x0, fail_wipe_state
    ldr x9, =k18_rng_state
    ldr x10, [x9, #K18_RNG_PREVIOUS_RAW]
    ldr x11, =0xfca549b234f67f0a
    cmp x10, x11
    b.ne fail_wipe_state
    ldr w10, [x9, #K18_RNG_SOURCE_HEALTH]
    cmp w10, #1
    b.ne fail_wipe_state
    add x0, x9, #52
    mov x1, #12
    bl zero_bytes
    cbnz x0, fail_wipe_state
    ldr x0, =k18_rng_seed
    mov x1, #32
    bl zero_bytes
    cbnz x0, fail_wipe_seed
    ldr x0, =out
    mov x1, #64
    bl fill_out
    ldr x0, =out
    mov x1, #1
    bl k18_random_bytes
    cmp x0, #K18_RNG_STATE
    b.ne fail_wipe_disabled
    ldr x0, =out
    bl out_is_a5
    cbnz x0, fail_wipe_disabled

    // After DRBG teardown, a repeated first RNDR word must still fail init.
    // Repeat the failed init to ensure its cleanup also retains health history.
    mov w9, #3
    ldr x10, =source_mode
    str w9, [x10]
    ldr x10, =source_calls
    str wzr, [x10]
    bl k18_rng_init
    cmp x0, #K18_RNG_HEALTH
    b.ne fail_repeat_after_failure
    ldr x10, =source_calls
    str wzr, [x10]
    bl k18_rng_init
    cmp x0, #K18_RNG_HEALTH
    b.ne fail_repeat_after_failure

    // Fresh entropy can initialize normally after teardown.
    mov w9, #0
    ldr x10, =source_mode
    str w9, [x10]
    ldr x10, =source_calls
    str wzr, [x10]
    bl k18_rng_init
    cbnz x0, fail_init

    // The SMP rejection cleanup preserves its caller return address and wipes
    // the complete slot, including health history and the private seed buffer.
    mov x0, #0
    bl k18_rng_clear_slot
    cbnz x0, fail_clear_slot
    ldr x0, =k18_rng_state
    mov x1, #K18_RNG_STATE_BYTES
    bl zero_bytes
    cbnz x0, fail_clear_slot
    ldr x0, =k18_rng_seed
    mov x1, #32
    bl zero_bytes
    cbnz x0, fail_clear_slot

    ldr x0, =pass_message
    bl semihost_write0
    mov x0, #0x20
    ldr x1, =exit_success
    hlt #0xf000
1:  wfe
    b 1b

fill_out:
    mov w2, #0xa5
.Lfill_out:
    strb w2, [x0], #1
    subs x1, x1, #1
    b.ne .Lfill_out
    ret
out_is_a5:
    mov x1, #64
.La5:
    ldrb w2, [x0], #1
    cmp w2, #0xa5
    b.ne .Lnot_a5
    subs x1, x1, #1
    b.ne .La5
    mov x0, #0
    ret
.Lnot_a5:
    mov x0, #1
    ret
zero_bytes:
    mov x2, #0
.Lzero:
    cbz x1, .Lzero_ok
    ldrb w3, [x0], #1
    cbnz w3, .Lzero_bad
    subs x1, x1, #1
    b .Lzero
.Lzero_ok: mov x0, #0; ret
.Lzero_bad: mov x0, #1; ret
compare_bytes:
    mov x3, #0
.Lcmp:
    cmp x3, x2
    b.hs .Lequal
    ldrb w4, [x0, x3]
    ldrb w5, [x1, x3]
    cmp w4, w5
    b.ne .Ldiff
    add x3, x3, #1
    b .Lcmp
.Lequal: mov x0, #0; ret
.Ldiff: mov x0, #1; ret
fail_init: ldr x0, =msg_init; b fail
fail_state: ldr x0, =msg_state; b fail
fail_generate: ldr x0, =msg_generate; b fail
fail_vector: ldr x0, =msg_vector; b fail
fail_instantiate_vector: ldr x0, =msg_instantiate_vector; b fail
fail_update_vector: ldr x0, =msg_update_vector; b fail
fail_length: ldr x0, =msg_length; b fail
fail_overlap: ldr x0, =msg_overlap; b fail
fail_boundary: ldr x0, =msg_boundary; b fail
fail_wipe: ldr x0, =msg_wipe; b fail
fail_wipe_status: ldr x0, =msg_wipe_status; b fail
fail_wipe_output: ldr x0, =msg_wipe_output; b fail
fail_wipe_state: ldr x0, =msg_wipe_state; b fail
fail_wipe_seed: ldr x0, =msg_wipe_seed; b fail
fail_wipe_disabled: ldr x0, =msg_wipe_disabled; b fail
fail_clear_slot: ldr x0, =msg_clear_slot; b fail
fail_block_wipe: ldr x0, =msg_block_wipe; b fail
fail_reseed: ldr x0, =msg_reseed; b fail
fail_reseed_vector: ldr x0, =msg_reseed_vector; b fail
fail_repeat_after_failure: ldr x0, =msg_repeat_after_failure; b fail
fail:
    bl semihost_write0
    mov x0, #0x20
    ldr x1, =exit_failure
    hlt #0xf000
2:  wfe
    b 2b
semihost_write0:
    mov x1, x0
    mov x0, #4
    hlt #0xf000
    ret

.global k18_rng_test_feature
k18_rng_test_feature:
    ldr x9, =test_feature
    ldr w0, [x9]
    ret
.global k18_rng_test_read
k18_rng_test_read:
    ldr x9, =source_mode
    ldr w9, [x9]
    cmp w9, #1
    b.eq .Linvalid
    mov w13, w9
    ldr x9, =source_calls
    ldr w10, [x9]
    add w12, w10, #1
    str w12, [x9]
    and w11, w10, #3
    cmp w13, #2
    b.eq .Lprovider_reseed
    cmp w13, #3
    b.eq .Lprovider_repeat_after_failure
    ldr x12, =entropy
    add x12, x12, x11, lsl #3
    ldr x0, [x12]
    mov x1, #1
    ret
.Lprovider_reseed:
    ldr x12, =reseed_entropy
    add x12, x12, x11, lsl #3
    ldr x0, [x12]
    mov x1, #1
    ret
.Lprovider_repeat_after_failure:
    cbnz w11, .Lprovider_repeat_distinct
    ldr x0, =0xfca549b234f67f0a
    mov x1, #1
    ret
.Lprovider_repeat_distinct:
    cmp w11, #1
    b.eq .Lprovider_word_505
    cmp w11, #2
    b.eq .Lprovider_word_606
    mov x0, #0x707
    mov x1, #1
    ret
.Lprovider_word_505:
    mov x0, #0x505
    mov x1, #1
    ret
.Lprovider_word_606:
    mov x0, #0x606
    mov x1, #1
    ret
.Linvalid:
    mov x0, xzr
    mov x1, xzr
    ret

.section .rodata
pass_message: .asciz "RNG_DRBG_MODEL_PASS\n"
msg_init: .asciz "RNG_DRBG_FAIL_INIT\n"
msg_state: .asciz "RNG_DRBG_FAIL_STATE\n"
msg_generate: .asciz "RNG_DRBG_FAIL_GENERATE\n"
msg_vector: .asciz "RNG_DRBG_FAIL_NIST_VECTOR\n"
msg_instantiate_vector: .asciz "RNG_DRBG_FAIL_INSTANTIATE_STATE\n"
msg_update_vector: .asciz "RNG_DRBG_FAIL_POST_GENERATE_STATE\n"
msg_length: .asciz "RNG_DRBG_FAIL_LENGTH\n"
msg_overlap: .asciz "RNG_DRBG_FAIL_OVERLAP\n"
msg_boundary: .asciz "RNG_DRBG_FAIL_RESEED_BOUNDARY\n"
msg_wipe: .asciz "RNG_DRBG_FAIL_WIPE\n"
msg_wipe_status: .asciz "RNG_DRBG_FAIL_WIPE_STATUS\n"
msg_wipe_output: .asciz "RNG_DRBG_FAIL_WIPE_OUTPUT\n"
msg_wipe_state: .asciz "RNG_DRBG_FAIL_WIPE_STATE\n"
msg_wipe_seed: .asciz "RNG_DRBG_FAIL_WIPE_SEED\n"
msg_wipe_disabled: .asciz "RNG_DRBG_FAIL_WIPE_DISABLED\n"
msg_block_wipe: .asciz "RNG_DRBG_FAIL_STACK_BLOCK_WIPE\n"
msg_clear_slot: .asciz "RNG_DRBG_FAIL_SLOT_CLEAR\n"
msg_reseed: .asciz "RNG_DRBG_FAIL_RESEED\n"
msg_reseed_vector: .asciz "RNG_DRBG_FAIL_RESEED_VECTOR\n"
msg_repeat_after_failure: .asciz "RNG_DRBG_FAIL_REPEAT_AFTER_FAILURE\n"
.balign 8
entropy: .byte 0xce,0x50,0xf3,0x3d,0xa5,0xd4,0xc1,0xd3,0xd4,0x00,0x4e,0xb3,0x52,0x44,0xb7,0xf2
         .byte 0xcd,0x7f,0x2e,0x50,0x76,0xfb,0xf6,0x78,0x0a,0x7f,0xf6,0x34,0xb2,0x49,0xa5,0xfc
instantiate_state: .byte 0x96,0xb2,0x0f,0xf3,0x5f,0xaa,0xf1,0xb2,0xe2,0x7f,0x53,0xe4,0xf6,0xa3,0xf2,0xa8
                   .byte 0xce,0xf7,0xf4,0x9e,0x16,0x4d,0x55,0xea,0xf9,0x57,0x34,0x8d,0xc3,0xfb,0x5b,0x84
first_generate_state: .byte 0x2e,0x8b,0xf0,0x7c,0x5a,0x29,0xb9,0x76,0x33,0x57,0x6a,0x7c,0x4d,0x53,0x43,0xdd
                      .byte 0x3f,0x93,0xdb,0xc9,0xdc,0x72,0x4d,0x65,0x4f,0x5f,0x2a,0x45,0xb8,0x18,0xc7,0xec
expected: .byte 0x65,0x45,0xc0,0x52,0x9d,0x37,0x24,0x43,0xb3,0x92,0xce,0xb3,0xae,0x3a,0x99,0xa3
          .byte 0x0f,0x96,0x3e,0xaf,0x31,0x32,0x80,0xf1,0xd1,0xa1,0xe8,0x7f,0x9d,0xb3,0x73,0xd3
          .byte 0x61,0xe7,0x5d,0x18,0x01,0x82,0x66,0x49,0x9c,0xcc,0xd6,0x4d,0x9b,0xbb,0x8d,0xe0
          .byte 0x18,0x5f,0x21,0x33,0x83,0x08,0x0f,0xad,0xde,0xc4,0x6b,0xae,0x1f,0x78,0x4e,0x5a
.section .data
.balign 8
test_feature: .word 1
source_mode: .word 0
source_calls: .word 0
.balign 8
reseed_entropy: .byte 0x26,0xc0,0x72,0x16,0x3a,0x4b,0xb7,0x99,0xd4,0x07,0xaf,0x66,0x62,0x36,0x96,0xa4
                .byte 0x51,0x17,0xfa,0x07,0x8b,0x17,0x5e,0xa1,0x2f,0x3c,0x10,0xe7,0x90,0xd0,0x46,0x00
reseed_state: .byte 0xb2,0xc0,0xcc,0x38,0xef,0x30,0x0a,0xcc,0x3a,0xdb,0xad,0x82,0x1d,0x4d,0xc9,0xbe
              .byte 0xbc,0x36,0xee,0x08,0x98,0x32,0x2e,0x75,0x7a,0xbe,0x8d,0xc9,0x12,0x42,0xff,0xd7
.balign 8
exit_success: .xword 0x20026,0
exit_failure: .xword 0x20026,1
.bss
.balign 16
out: .space 64
stack: .space 32768
stack_top:
