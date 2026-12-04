#include "rng_abi.inc"

.section .text.boot,"ax"
.balign 4
.global _start
_start:
    msr     daifset, #15
    ldr     x9, =stack_top
    mov     sp, x9

    // Unsupported hardware must not call the provider's RNDR read hook.
    mov     w9, #0
    ldr     x10, =test_feature
    str     w9, [x10]
    mov     w9, #0
    ldr     x10, =read_calls
    str     w9, [x10]
    ldr     x10, =read_calls
    str     wzr, [x10]
    mov     x0, #0xa5
    bl      fill_seed
    bl      k18_rng_source_init
    cmp     x0, #K18_RNG_UNSUPPORTED
    b.ne    fail_feature
    ldr     w9, =read_calls
    ldr     w9, [x9]
    cbnz    w9, fail_feature
    bl      seed_is_zero
    cbnz    x0, fail_feature

    // Reserved nonzero feature values are unsupported and must not read RNDRRS.
    mov     w9, #2
    ldr     x10, =test_feature
    str     w9, [x10]
    ldr     x10, =read_calls
    str     wzr, [x10]
    mov     x0, #0xa5
    bl      fill_seed
    bl      k18_rng_source_init
    cmp     x0, #K18_RNG_UNSUPPORTED
    b.ne    fail_reserved
    ldr     x9, =read_calls
    ldr     w9, [x9]
    cbnz    w9, fail_reserved
    bl      seed_is_zero
    cbnz    x0, fail_reserved
    // Four valid, distinct words are collected into the 32-byte seed.
    mov     w9, #1
    ldr     x10, =test_feature
    str     w9, [x10]
    mov     w9, #0
    ldr     x10, =scenario
    str     w9, [x10]
    ldr     x10, =read_calls
    str     w9, [x10]
    bl      k18_rng_source_init
    cbnz    x0, fail_valid
    ldr     x0, =k18_rng_seed
    ldr     x1, =expected_seed
    mov     x2, #32
    bl      compare_bytes
    cbnz    x0, fail_valid
    ldr     x9, =read_calls
    ldr     w9, [x9]
    cmp     w9, #4
    b.ne    fail_valid

    ldr x9, =k18_rng_state
    ldr x10, [x9, #K18_RNG_PREVIOUS_RAW]
    cmp x10, #0x404
    b.ne fail_health_state
    ldr w10, [x9, #K18_RNG_SOURCE_HEALTH]
    cmp w10, #1
    b.ne fail_health_state

    // The adjacent-word health check continues across source collections.
    mov w9, #5
    ldr x10, =scenario
    str w9, [x10]
    ldr x10, =read_calls
    str wzr, [x10]
    mov x0, #0xa5
    bl fill_seed
    bl k18_rng_source_init
    cmp x0, #K18_RNG_HEALTH
    b.ne fail_cross_call_status
    ldr x9, =read_calls
    ldr w9, [x9]
    cmp w9, #1
    b.ne fail_cross_call_count
    bl seed_is_zero
    cbnz x0, fail_cross_call_wipe

    // Exhausted attempts stop at eight and wipe partial seed material.
    mov     w9, #1
    ldr     x10, =scenario
    str     w9, [x10]
    ldr     x10, =read_calls
    str     wzr, [x10]
    mov     x0, #0xa5
    bl      fill_seed
    bl      k18_rng_source_init
    cmp     x0, #K18_RNG_SOURCE

    b.ne    fail_exhaust_status

    ldr     x9, =read_calls
    ldr     w9, [x9]
    cmp     w9, #8

    b.ne    fail_exhaust_count

    bl      seed_is_zero

    cbnz    x0, fail_exhaust_wipe

    // Failure after one collected word wipes every byte of partial material.
    mov     w9, #4
    ldr     x10, =scenario
    str     w9, [x10]
    ldr     x10, =read_calls
    str     wzr, [x10]
    mov     x0, #0xa5
    bl      fill_seed
    bl      k18_rng_source_init
    cmp     x0, #K18_RNG_SOURCE
    b.ne    fail_partial_status
    ldr     x9, =read_calls
    ldr     w9, [x9]
    cmp     w9, #9
    b.ne    fail_partial_count
    bl      seed_is_zero
    cbnz    x0, fail_partial_wipe
    // Six invalid results recover on attempt seven for the first word.
    mov     w9, #2
    ldr     x10, =scenario
    str     w9, [x10]
    ldr     x10, =read_calls
    str     wzr, [x10]
    bl      k18_rng_source_init
    cbnz    x0, fail_recovery
    ldr     x9, =read_calls
    ldr     w9, [x9]
    cmp     w9, #10
    b.ne    fail_recovery

    // Adjacent duplicate words reject the source and clear the seed.
    mov     w9, #3
    ldr     x10, =scenario
    str     w9, [x10]
    ldr     x10, =read_calls
    str     wzr, [x10]
    mov     x0, #0xa5
    bl      fill_seed
    bl      k18_rng_source_init
    cmp     x0, #K18_RNG_HEALTH
    b.ne    fail_health
    bl      seed_is_zero
    cbnz    x0, fail_health

    ldr     x0, =pass_message
    bl      semihost_write0
    mov     x0, #0x20
    ldr     x1, =exit_success
    hlt     #0xf000
1:  wfe
    b       1b

fill_seed:
    ldr     x9, =k18_rng_seed
    mov     x10, #32
.Lfill:
    strb    w0, [x9], #1
    subs    x10, x10, #1
    b.ne    .Lfill
    ret
seed_is_zero:
    ldr     x9, =k18_rng_seed
    mov     x10, #32
.Lzero_check:
    ldrb    w11, [x9], #1
    cbnz    w11, .Lnot_zero
    subs    x10, x10, #1
    b.ne    .Lzero_check
    mov     x0, #0
    ret
.Lnot_zero:
    mov     x0, #1
    ret
compare_bytes:
    mov     x3, #0
.Lcompare:
    cmp     x3, x2
    b.hs    .Lequal
    ldrb    w4, [x0, x3]
    ldrb    w5, [x1, x3]
    cmp     w4, w5
    b.ne    .Ldifferent
    add     x3, x3, #1
    b       .Lcompare
.Lequal:
    mov     x0, #0
    ret
.Ldifferent:
    mov     x0, #1
    ret

fail_feature:   ldr x0, =msg_feature; b fail
fail_valid:     ldr x0, =msg_valid; b fail
fail_reserved:  ldr x0, =msg_reserved; b fail
fail_exhaust:   ldr x0, =msg_exhaust; b fail
fail_exhaust_status: ldr x0, =msg_status; b fail
fail_exhaust_count: ldr x0, =msg_count; b fail
fail_exhaust_wipe: ldr x0, =msg_wipe; b fail
fail_recovery:  ldr x0, =msg_recovery; b fail
fail_partial_status: ldr x0, =msg_status; b fail
fail_partial_count: ldr x0, =msg_count; b fail
fail_partial_wipe: ldr x0, =msg_wipe; b fail
fail_health:    ldr x0, =msg_health; b fail
fail_cross_call_health: ldr x0, =msg_cross_call_health; b fail
fail_cross_call_status: ldr x0, =msg_cross_call_status; b fail
fail_cross_call_count: ldr x0, =msg_cross_call_count; b fail
fail_cross_call_wipe: ldr x0, =msg_cross_call_wipe; b fail
fail_health_state: ldr x0, =msg_health_state; b fail
fail:
    bl      semihost_write0
    mov     x0, #0x20
    ldr     x1, =exit_failure
    hlt     #0xf000
2:  wfe
    b       2b
semihost_write0:
    mov     x1, x0
    mov     x0, #4
    hlt     #0xf000
    ret

#ifdef K18_RNG_TEST
.global k18_rng_test_feature
k18_rng_test_feature:
    ldr     x9, =test_feature
    ldr     w0, [x9]
    ret
.global k18_rng_test_read
k18_rng_test_read:
    ldr     x9, =read_calls
    ldr     w10, [x9]
    add     w10, w10, #1
    str     w10, [x9]
    ldr     x9, =scenario
    ldr     w11, [x9]
    cmp     w11, #4
    b.eq    .Lprovider_partial
    cmp     w11, #1
    b.eq    .Lprovider_invalid
    cmp     w11, #2
    b.ne    .Lprovider_value
    cmp     w10, #7
    b.lo    .Lprovider_invalid
.Lprovider_value:
    cmp     w11, #3
    b.eq    .Lprovider_repeat
    cmp     w11, #5
    b.eq    .Lprovider_cross_call
    // Normal source words are 0x101, 0x202, 0x303, and 0x404.
    lsl     x0, x10, #8
    add     x0, x0, x10
    mov     x1, #1
    ret
.Lprovider_repeat:
    mov     x0, #0x55
    mov     x1, #1
    ret
.Lprovider_cross_call:
    mov     x0, #0x404
    mov     x1, #1
    ret
.Lprovider_partial:
    cmp     w10, #1
    b.ne    .Lprovider_invalid
    mov     x0, #0x101
    mov     x1, #1
    ret
.Lprovider_invalid:
    mov     x0, xzr
    mov     x1, xzr
    ret
#endif

.section .rodata
pass_message: .asciz "RNG_SOURCE_MODEL_PASS\n"
msg_feature: .asciz "RNG_SOURCE_FAIL_FEATURE_GATE\n"
msg_valid: .asciz "RNG_SOURCE_FAIL_VALID_WORDS\n"
msg_reserved: .asciz "RNG_SOURCE_FAIL_RESERVED_FEATURE\n"
msg_exhaust: .asciz "RNG_SOURCE_FAIL_EXHAUSTION_WIPE\n"
msg_status: .asciz "RNG_SOURCE_FAIL_STATUS\n"
msg_count: .asciz "RNG_SOURCE_FAIL_COUNT\n"
msg_wipe: .asciz "RNG_SOURCE_FAIL_WIPE\n"
msg_recovery: .asciz "RNG_SOURCE_FAIL_RETRY_RECOVERY\n"
msg_health: .asciz "RNG_SOURCE_FAIL_REPEAT_WIPE\n"
msg_cross_call_health: .asciz "RNG_SOURCE_FAIL_CROSS_CALL_REPEAT\n"
msg_cross_call_status: .asciz "RNG_SOURCE_FAIL_CROSS_CALL_STATUS\n"
msg_cross_call_count: .asciz "RNG_SOURCE_FAIL_CROSS_CALL_COUNT\n"
msg_cross_call_wipe: .asciz "RNG_SOURCE_FAIL_CROSS_CALL_WIPE\n"
msg_health_state: .asciz "RNG_SOURCE_FAIL_STORED_HEALTH_STATE\n"
expected_seed:
    .xword 0x101, 0x202, 0x303, 0x404

.section .data
.balign 8
test_feature: .word 0
scenario: .word 0
read_calls: .word 0
.balign 8
exit_success: .xword 0x20026,0
exit_failure: .xword 0x20026,1

.bss
.balign 16
stack: .space 32768
stack_top:
















