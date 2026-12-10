// SPDX-License-Identifier: Apache-2.0
// Modified by K18 ARM contributors in 2026.
// Bounded read-only access to the architected physical counter.
.section .text.clock,"ax"
.balign 4

.equ K18_CLOCK_MIN_HZ, 1000000
.equ K18_CLOCK_MAX_HZ, 10000000000
.equ K18_CLOCK_POLL_LIMIT, 4096

.global k18_clock_frequency
.type k18_clock_frequency,%function
k18_clock_frequency:
    mrs     x0, CNTFRQ_EL0
    ret

.global k18_clock_read
.type k18_clock_read,%function
k18_clock_read:
#ifdef K18_CLOCK_TEST_TRAP
    // x9 carries a physical pointer to the test-only EL2 terminal record. The
    // EL2 trap handler uses it only if CNTPCT_EL0 faults before this returns.
    adrp    x9, k18_clock_test_el2_record
    add     x9, x9, :lo12:k18_clock_test_el2_record
#endif
    mrs     x0, CNTPCT_EL0
    ret

// x0=Hz; return zero only for the supported inclusive 1 MHz..10 GHz range.
.global k18_clock_validate_frequency
.type k18_clock_validate_frequency,%function
k18_clock_validate_frequency:
    movz    x9, #0x4240
    movk    x9, #0x000f, lsl #16
    cmp     x0, x9
    b.lo    .Lfreq_invalid
    movz    x9, #0xe400
    movk    x9, #0x40be, lsl #16
    movk    x9, #2, lsl #32
    cmp     x0, x9
    b.hi    .Lfreq_invalid
    mov     x0, xzr
    ret
.Lfreq_invalid:
    mov     x0, #1
    ret

// Startup validation. A bad frequency or a nonadvancing/regressing counter
// raises BRK so the reviewed EL1 vector writes the existing terminal record.
.global k18_clock_init
.type k18_clock_init,%function
k18_clock_init:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    bl      k18_clock_frequency
    mov     x19, x0
#ifdef K18_CLOCK_TEST_BAD_FREQ
    ldr     x0, =K18_CLOCK_TEST_BAD_FREQ
#endif
    bl      k18_clock_validate_frequency
    cbnz    x0, k18_clock_failure_trap
    bl      k18_clock_read
    mov     x19, x0
    mov     w20, #K18_CLOCK_POLL_LIMIT
.Lclock_poll:
    bl      k18_clock_read
    sub     x9, x0, x19             // Unsigned modulo-2^64 elapsed ticks.
    tbnz    x9, #63, k18_clock_failure_trap // Regression/ambiguous half-range interval.
    cbnz    x9, .Lclock_ok
    subs    w20, w20, #1
    b.ne    .Lclock_poll
.global k18_clock_failure_trap
k18_clock_failure_trap:
    brk     #0x18
    b       .Lclock_park
.Lclock_ok:
    mov     x0, xzr
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.Lclock_park:
    msr     DAIFSet, #15
    dsb     sy
.Lclock_park_loop:
    wfe
    b       .Lclock_park_loop

.ltorg
.section .note.GNU-stack,"",%progbits
