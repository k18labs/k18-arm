// SPDX-License-Identifier: Apache-2.0
// Modified by K18 ARM contributors in 2026.
#include "boot_abi.inc"
#include "clock_test_abi.inc"

#ifndef K18_CLOCK_TEST_CASE
#define K18_CLOCK_TEST_CASE 0
#endif
#if K18_CLOCK_TEST_CASE < 0 || K18_CLOCK_TEST_CASE > 5
#error "K18_CLOCK_TEST_CASE is 0 normal, 1..3 invalid frequency, 4 trapped counter"
#endif

.section .text.clock_test,"ax"
.balign 4
.global k18_clock_test_after
.type k18_clock_test_after,%function
k18_clock_test_after:
    // Keep the Task 6 synthetic harness's callee-saved state intact so its
    // independent post-enable map/QMP record can still be published below.
    stp     x29, x30, [sp, #-96]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]

    adrp    x19, k18_clock_test_result
    add     x19, x19, :lo12:k18_clock_test_result
    mov     x8, #(CLOCK_RESULT_BYTES/16)
    mov     x9, x19
.Lclock_clear_result:
    stp     xzr, xzr, [x9], #16
    subs    x8, x8, #1
    b.ne    .Lclock_clear_result
    ldr     x9, =CLOCK_RESULT_MAGIC
    str     x9, [x19, #CLOCK_RESULT_MAGIC_OFF]
    mov     x9, #CLOCK_RESULT_VERSION
    str     x9, [x19, #CLOCK_RESULT_VERSION_OFF]

    adrp    x20, k18_mmu_test_boot_info
    add     x20, x20, :lo12:k18_mmu_test_boot_info
    ldr     w9, [x20, #INITIAL_EL_OFFSET]
    str     x9, [x19, #CLOCK_RESULT_SOURCE_EL]
    adrp    x20, k18_clock_test_pre_record
    add     x20, x20, :lo12:k18_clock_test_pre_record
    ldr     x9, [x20, #CLOCK_PRE_CNTHCTL]
    str     x9, [x19, #CLOCK_RESULT_CNTHCTL]
    ldr     x9, [x20, #CLOCK_PRE_HCR_EL2]
    str     x9, [x19, #CLOCK_RESULT_HCR_EL2]
    mrs     x9, ID_AA64MMFR1_EL1
    str     x9, [x19, #CLOCK_RESULT_ID_AA64MMFR1_EL1]
    ldr     x9, [x20, #CLOCK_PRE_FREQUENCY]
    str     x9, [x19, #CLOCK_RESULT_PRE_FREQUENCY]
    ldr     x9, [x20, #CLOCK_PRE_COUNTER]
    str     x9, [x19, #CLOCK_RESULT_BEFORE]

    // Publish the profile and EL2 permission snapshot before any access that
    // can trap, including the negative CNTPCT test with EL1PCTEN withheld.
    mov     x9, x19
    add     x10, x19, #CLOCK_RESULT_BYTES
    mrs     x11, CTR_EL0
    ubfx    x11, x11, #16, #4
    mov     x12, #4
    lsl     x12, x12, x11
    sub     x13, x12, #1
    bic     x14, x9, x13
.Lclock_clean_initial:
    dc      cvac, x14
    add     x14, x14, x12
    cmp     x14, x10
    b.lo    .Lclock_clean_initial
    dsb     sy
    adrp    x9, k18_mmu_test_boot_info
    add     x9, x9, :lo12:k18_mmu_test_boot_info
    ldr     x0, [x9, #KERNEL_BASE_OFFSET]
    adrp    x10, k18_clock_test_result
    add     x10, x10, :lo12:k18_clock_test_result
    adrp    x11, __k18_kernel_start
    add     x11, x11, :lo12:__k18_kernel_start
    sub     x10, x10, x11
    add     x0, x0, x10
    bl      k18_clock_write_pointer_marker
    cbnz    x0, .Lclock_test_bad

    bl      k18_clock_frequency
    mov     x21, x0
    str     x21, [x19, #CLOCK_RESULT_FREQUENCY]
#ifdef K18_CLOCK_TEST_BAD_FREQ
    ldr     x9, =K18_CLOCK_TEST_BAD_FREQ
    str     x9, [x19, #CLOCK_RESULT_DEADLINE_BUDGET]
#endif
    bl      k18_clock_init
    cbnz    x0, .Lclock_test_bad
    bl      k18_clock_read
    mov     x23, x0
    str     x23, [x19, #CLOCK_RESULT_AFTER]
    ldr     x22, [x19, #CLOCK_RESULT_BEFORE]
    sub     x24, x23, x22
    tbnz    x24, #63, .Lclock_test_bad
    cbz     x24, .Lclock_test_bad
    str     x24, [x19, #CLOCK_RESULT_ELAPSED]

    // Measure one frequency-derived millisecond using a bounded outer loop.
    mov     x9, #1000
    udiv    x25, x21, x9
    cbz     x25, .Lclock_test_bad
    bl      k18_clock_read
    mov     x26, x0
    movz    x28, #16, lsl #16        // 1,048,576 poll iterations maximum.
.Lclock_deadline_poll:
    bl      k18_clock_read
    sub     x27, x0, x26
    tbnz    x27, #63, .Lclock_test_bad
    cmp     x27, x25
    b.hs    .Lclock_deadline_done
    subs    x28, x28, #1
    b.ne    .Lclock_deadline_poll
    b       .Lclock_test_bad
.Lclock_deadline_done:
    str     x27, [x19, #CLOCK_RESULT_DEADLINE_DELTA]
    str     x25, [x19, #CLOCK_RESULT_DEADLINE_BUDGET]
    mov     x9, #1
    str     x9, [x19, #CLOCK_RESULT_DEADLINE_RESULT]

    mrs     x9, CurrentEL
    cmp     x9, #4
    b.ne    .Lclock_test_bad
    mov     x9, #1
    str     x9, [x19, #CLOCK_RESULT_TARGET_EL]
    mrs     x9, DAIF
    and     x10, x9, #0x3c0
    mov     x11, #0x3c0
    cmp     x10, x11
    b.ne    .Lclock_test_bad
    str     x9, [x19, #CLOCK_RESULT_DAIF]
    mov     x9, #4                  // Pre/post samples plus deadline endpoints.
    str     x9, [x19, #CLOCK_RESULT_SAMPLES]
#ifdef K18_TIMER_EVENT_STREAM_TEST
    // Isolated opt-in probe: verify the EL1 Generic Timer event stream wakes
    // WFE and remains within the selected EVNTI interval at live CNTFRQ.
    mov     x0, x19
    bl      k18_timer_event_stream_probe
    cbnz    x0, .Lclock_test_bad
#endif
    mov     x9, #1                  // Publish success only after all checks.
    str     x9, [x19, #CLOCK_RESULT_STATUS_OFF]
    mov     x9, x19
    add     x10, x19, #CLOCK_RESULT_BYTES
    mrs     x11, CTR_EL0
    ubfx    x11, x11, #16, #4
    mov     x12, #4
    lsl     x12, x12, x11
    sub     x13, x12, #1
    bic     x14, x9, x13
.Lclock_clean_result:
    dc      cvac, x14
    add     x14, x14, x12
    cmp     x14, x10
    b.lo    .Lclock_clean_result
    dsb     sy


    adr     x1, .Lclock_marker
    mov     x2, #(.Lclock_marker_end-.Lclock_marker)
    bl      write_qemu_line
    cbnz    x0, .Lclock_test_bad
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #96
    b       k18_mmu_test_after

// Test-only serial fallback: make the published QMP record address visible
// without relying on HMP CPU-register introspection.
.type k18_clock_write_pointer_marker,%function
k18_clock_write_pointer_marker:
    stp     x19, x20, [sp, #-32]!
    stp     x21, x30, [sp, #16]
    mov     x19, x0
    adrp    x20, k18_clock_test_pointer_digits
    add     x20, x20, :lo12:k18_clock_test_pointer_digits
    mov     x21, #60
    mov     x9, #0
    adr     x10, .Lclock_hex_digits
.Lclock_pointer_digit:
    lsr     x11, x19, x21
    and     x11, x11, #15
    ldrb    w11, [x10, x11]
    strb    w11, [x20, x9]
    add     x9, x9, #1
    subs    x21, x21, #4
    b.ge    .Lclock_pointer_digit
    adr     x1, .Lclock_pointer_prefix
    mov     x2, #(.Lclock_pointer_prefix_end-.Lclock_pointer_prefix)
    bl      write_qemu_line
    cbnz    x0, .Lclock_pointer_done
    mov     x1, x20
    mov     x2, #16
    bl      write_qemu_line
    cbnz    x0, .Lclock_pointer_done
    adr     x1, .Lclock_pointer_newline
    mov     x2, #(.Lclock_pointer_newline_end-.Lclock_pointer_newline)
    bl      write_qemu_line
.Lclock_pointer_done:
    ldp     x21, x30, [sp, #16]
    ldp     x19, x20, [sp], #32
    ret

.Lclock_test_bad:
    brk     #0x19
    msr     DAIFSet, #15
.Lclock_test_halt:
    wfe
    b       .Lclock_test_halt

    .section .rodata.clock_test,"a"
.Lclock_marker:
    .ascii "K18 ARM clock continuation\r\n"
.Lclock_marker_end:
.Lclock_pointer_prefix:
    .ascii "K18 CLOCK PTR "
.Lclock_pointer_prefix_end:
.Lclock_pointer_newline:
    .ascii "\r\n"
.Lclock_pointer_newline_end:
.Lclock_hex_digits:
    .ascii "0123456789abcdef"

    .section .bss.clock_test,"aw",%nobits
    .balign 4096
    .global k18_clock_test_result
k18_clock_test_result:
    .zero CLOCK_RESULT_BYTES
    .balign 4096
    .global k18_clock_test_pre_record
k18_clock_test_pre_record:
    .zero CLOCK_PRE_RECORD_BYTES
    .balign 16
    .global k18_clock_test_pointer_digits
k18_clock_test_pointer_digits:
    .zero 16
#ifdef K18_CLOCK_TEST_TRAP
    .balign 4096
    .global k18_clock_test_el2_record
k18_clock_test_el2_record:
    .zero CLOCK_EL2_FAULT_RECORD_BYTES
#endif

.section .note.GNU-stack,"",%progbits
