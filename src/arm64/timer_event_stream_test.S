// SPDX-License-Identifier: Apache-2.0
// Opt-in QEMU probe for a bounded Generic Timer event-stream WFE wake.
#include "clock_test_abi.inc"

.section .text.timer_event_stream_test,"ax"
.balign 4
.global k18_timer_event_stream_probe
.type k18_timer_event_stream_probe,%function
// x0=clock test result with pre-handoff EL/HCR evidence -> x0=status.
k18_timer_event_stream_probe:
    stp     x29, x30, [sp, #-64]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    mov     x19, x0
    cbz     x19, .Ltimer_event_fail_profile

    // Reject unexpected host-extension state before changing CNTKCTL_EL1.
    ldr     x9, [x19, #CLOCK_RESULT_SOURCE_EL]
    cmp     x9, #1
    b.eq    .Ltimer_event_el1
    cmp     x9, #2
    b.ne    .Ltimer_event_fail_profile
    ldr     x9, [x19, #CLOCK_RESULT_HCR_EL2]
    mov     x10, #(1 << 31)            // The handoff allows RW only.
    cmp     x9, x10
    b.ne    .Ltimer_event_fail_profile
    b       .Ltimer_event_profile_ok
.Ltimer_event_el1:
    ldr     x9, [x19, #CLOCK_RESULT_HCR_EL2]
    cbnz    x9, .Ltimer_event_fail_profile
.Ltimer_event_profile_ok:
    ldr     x21, [x19, #CLOCK_RESULT_FREQUENCY]
    ldr     x10, =62500000
    cmp     x21, x10
    b.eq    .Ltimer_event_freq_ok
    ldr     x10, =1000000000
    cmp     x21, x10
    b.ne    .Ltimer_event_fail_frequency
.Ltimer_event_freq_ok:
    // EVNTI=15 selects CNTVCT[15]; either transition direction has a maximum
    // interval of 2^16 counter ticks. Keep every unrelated control bit.
    mrs     x20, CNTKCTL_EL1
    mov     x10, #0xfc                 // Clear EVNTEN, EVNTDIR, and EVNTI.
    mov     x12, #0xf4                 // Enable 0->1 events at EVNTI=15.
    bic     x11, x20, x10
    msr     CNTKCTL_EL1, x11
    isb
    sevl
    wfe
    isb

    // Align just after a known 0->1 transition of CNTVCT[15]. A QEMU model
    // that implements WFE as a NOP/yield then wakes too early and fails the
    // lower bound instead of falsely claiming timer-event coverage.
    mrs     x22, CNTVCT_EL0
    mov     x24, #131072
.Ltimer_event_align_high:
    mrs     x23, CNTVCT_EL0
    sub     x9, x23, x22
    cmp     x9, x24
    b.hi    .Ltimer_event_fail_alignment
    tbnz    x23, #15, .Ltimer_event_align_low
    b       .Ltimer_event_align_high
.Ltimer_event_align_low:
    mrs     x23, CNTVCT_EL0
    sub     x9, x23, x22
    cmp     x9, x24
    b.hi    .Ltimer_event_fail_alignment
    tbnz    x23, #15, .Ltimer_event_align_low
.Ltimer_event_align_rise:
    mrs     x23, CNTVCT_EL0
    sub     x9, x23, x22
    cmp     x9, x24
    b.hi    .Ltimer_event_fail_alignment
    tbz     x23, #15, .Ltimer_event_align_rise

    // Current count has just crossed low-to-high; enable exactly that event
    // direction and measure one complete selected-bit edge interval.
    orr     x11, x11, x12
    msr     CNTKCTL_EL1, x11
    isb
    mrs     x22, CNTVCT_EL0
    wfe
    isb
    mrs     x23, CNTVCT_EL0
    sub     x23, x23, x22

    msr     CNTKCTL_EL1, x20
    isb
    cbz     x23, .Ltimer_event_fail_early
    mov     x24, #32768
    cmp     x23, x24
    b.lo    .Ltimer_event_fail_early
    mov     x24, #131072
    cmp     x23, x24
    b.hi    .Ltimer_event_fail_late
    str     x23, [x19, #CLOCK_RESULT_EVENT_ELAPSED]
    str     x24, [x19, #CLOCK_RESULT_EVENT_LIMIT]
    mov     x0, xzr
    b       .Ltimer_event_return
.Ltimer_event_fail_profile:
    adr     x1, .Ltimer_event_profile_message
    mov     x2, #(.Ltimer_event_profile_message_end-.Ltimer_event_profile_message)
    b       .Ltimer_event_report_fail
.Ltimer_event_fail_frequency:
    adr     x1, .Ltimer_event_frequency_message
    mov     x2, #(.Ltimer_event_frequency_message_end-.Ltimer_event_frequency_message)
    b       .Ltimer_event_report_fail
.Ltimer_event_fail_alignment:
    adr     x1, .Ltimer_event_alignment_message
    mov     x2, #(.Ltimer_event_alignment_message_end-.Ltimer_event_alignment_message)
    b       .Ltimer_event_report_fail
.Ltimer_event_fail_early:
    adr     x1, .Ltimer_event_early_message
    mov     x2, #(.Ltimer_event_early_message_end-.Ltimer_event_early_message)
    b       .Ltimer_event_report_fail
.Ltimer_event_fail_late:
    adr     x1, .Ltimer_event_late_message
    mov     x2, #(.Ltimer_event_late_message_end-.Ltimer_event_late_message)
.Ltimer_event_report_fail:
    bl      write_qemu_line
    mov     x0, #1
.Ltimer_event_return:
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #64
    ret
.size k18_timer_event_stream_probe, .-k18_timer_event_stream_probe

.section .rodata.timer_event_stream_test,"a"
.Ltimer_event_profile_message:
    .ascii "K18 TIMER EVENT PROFILE FAIL\r\n"
.Ltimer_event_profile_message_end:
.Ltimer_event_frequency_message:
    .ascii "K18 TIMER EVENT CNTFRQ FAIL\r\n"
.Ltimer_event_frequency_message_end:
.Ltimer_event_alignment_message:
    .ascii "K18 TIMER EVENT ALIGN FAIL\r\n"
.Ltimer_event_alignment_message_end:
.Ltimer_event_early_message:
    .ascii "K18 TIMER EVENT WFE RETURNED EARLY\r\n"
.Ltimer_event_early_message_end:
.Ltimer_event_late_message:
    .ascii "K18 TIMER EVENT WFE EXCEEDED BOUND\r\n"
.Ltimer_event_late_message_end:
