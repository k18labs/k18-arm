// SPDX-License-Identifier: Apache-2.0
#include "rng_abi.inc"

.section .text.boot,"ax"
.balign 4
.global _start
_start:
    msr     daifset, #15
    ldr     x9, =stack_top
    mov     sp, x9

    mrs     x19, ID_AA64ISAR0_EL1
    lsr     x19, x19, #60        // FEAT_RNG field
    cmp     x19, #1
    b.ne    .Linit

    // Report an independent RNDRRS status sample without exposing its value.
    mrs     x10, S3_3_C2_C4_1    // RNDRRS
    mrs     x9, NZCV
    mov     x10, xzr
    lsr     x9, x9, #28
    ldr     x1, =sample_success
    cbz     x9, .Lreport_sample
    ldr     x1, =sample_unexpected
    cmp     x9, #4
    b.ne    .Lreport_sample
    ldr     x1, =sample_unavailable
.Lreport_sample:
    mov     x0, #4              // SYS_WRITE0
    hlt     #0xf000

.Linit:
    bl      k18_rng_init
    mov     x20, x0
    cmp     x19, #1
    b.eq    .Lfeature_present
    ldr     x1, =feature_unavailable
    cmp     x20, #K18_RNG_UNSUPPORTED
    b.eq    .Lreport_result
    b       .Lunexpected
.Lfeature_present:
    ldr     x1, =source_failure
    cmp     x20, #K18_RNG_SOURCE
    b.eq    .Lreport_result
    ldr     x1, =health_failure
    cmp     x20, #K18_RNG_HEALTH
    b.eq    .Lreport_result
    cbnz    x20, .Lunexpected

    // Ask the seeded DRBG for bytes, then discard them in the guest.
    sub     sp, sp, #16
    mov     x0, sp
    mov     x1, #16
    bl      k18_random_bytes
    stp     xzr, xzr, [sp], #16
    cbnz    x0, .Lunexpected
    ldr     x1, =seed_ok
    b       .Lreport_result
.Lunexpected:
    ldr     x1, =unexpected_status
    mov     x20, #1
.Lreport_result:
    mov     x0, #4              // SYS_WRITE0
    hlt     #0xf000
    ldr     x9, =0x20026        // ADP_Stopped_ApplicationExit
    stp     x9, x20, [sp, #-16]!
    mov     x1, sp
    mov     x0, #0x20           // SYS_EXIT_EXTENDED
    hlt     #0xf000
.Lpark:
    wfe
    b       .Lpark

.section .rodata
sample_success:      .asciz "RNG_LIVE_RNDRRS NZCV=0000\n"
sample_unavailable:  .asciz "RNG_LIVE_RNDRRS NZCV=0100\n"
sample_unexpected:   .asciz "RNG_LIVE_RNDRRS unexpected NZCV\n"
feature_unavailable: .asciz "RNG_LIVE_RESULT RNG_LIVE_FEAT_RNG_UNAVAILABLE\n"
source_failure:      .asciz "RNG_LIVE_RESULT RNG_LIVE_SOURCE_RETRY_EXHAUSTED\n"
health_failure:      .asciz "RNG_LIVE_RESULT RNG_LIVE_SOURCE_HEALTH_FAILURE\n"
unexpected_status:   .asciz "RNG_LIVE_RESULT RNG_LIVE_UNEXPECTED_STATUS\n"
seed_ok:             .asciz "RNG_LIVE_RESULT RNG_LIVE_SEED_OK\n"

.bss
.balign 16
    .space 32768
stack_top:
