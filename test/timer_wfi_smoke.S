// SPDX-License-Identifier: Apache-2.0
// Isolated QEMU probe for a physical Generic Timer PPI waking masked WFI.

.section .text.boot,"ax"
.balign 4
.global _start
_start:
    msr     DAIFSet, #15
    mrs     x9, CurrentEL
    cmp     x9, #8
    b.eq    enter_el1_from_el2
    cmp     x9, #4
    b.ne    fail_profile
    b       timer_el1_start
enter_el1_from_el2:
    // Mirror K18's EL2-to-EL1 permission setup and preserve unrelated bits.
    mov     x9, #(1 << 31)          // HCR_EL2.RW, remaining controls clear.
    msr     HCR_EL2, x9
    isb
    mrs     x10, CNTHCTL_EL2
    orr     x10, x10, #3            // EL1PCTEN | EL1PTEN.
    msr     CNTHCTL_EL2, x10
    isb
    adrp    x10, timer_el1_stack_top
    add     x10, x10, :lo12:timer_el1_stack_top
    msr     SP_EL1, x10
    adr     x10, timer_el1_start
    msr     ELR_EL2, x10
    mov     x10, #0x3c5             // EL1h with DAIF masked.
    msr     SPSR_EL2, x10
    eret
timer_el1_start:
    msr     DAIFSet, #15
    ldr     x9, =stack_top
    mov     sp, x9

    // This standalone model uses QEMU virt GICv2: enable Group 1 PPI 30
    // (EL1 physical timer) before arming CNTP_EL0.
    ldr     x9, =0x08000080          // GICD_IGROUPR0
    ldr     w10, [x9]
    mov     w11, #(1 << 30)
    orr     w10, w10, w11
    str     w10, [x9]
    ldr     x9, =0x08000100          // GICD_ISENABLER0
    str     w11, [x9]
    ldr     x9, =0x08000000          // GICD_CTLR, Group 1 enable
    mov     w10, #2
    str     w10, [x9]
    ldr     x9, =0x08010004          // GICC_PMR
    mov     w10, #0xff
    str     w10, [x9]
    ldr     x9, =0x08010000          // GICC_CTLR, Group 1 enable
    mov     w10, #2
    str     w10, [x9]
    dsb     sy
    isb

    mrs     x19, CurrentEL
    cmp     x19, #4
    b.ne    fail_profile
    mrs     x19, CNTFRQ_EL0
    ldr     x9, =62500000
    cmp     x19, x9
    b.eq    1f
    ldr     x9, =1000000000
    cmp     x19, x9
    b.ne    fail_frequency
1:
    // A one-millisecond deadline scales with the configured counter rate.
    mov     x9, #1000
    udiv    x20, x19, x9
    cbz     x20, fail_frequency
    mrs     x21, CNTPCT_EL0
    add     x22, x21, x20
    msr     CNTP_CVAL_EL0, x22
    mov     x9, #1                   // ENABLE=1, IMASK=0
    msr     CNTP_CTL_EL0, x9
    isb
    mrs     x21, CNTPCT_EL0
.Lwait_timer_expiry:
    wfi
    isb
    mrs     x9, CNTP_CTL_EL0
    tbnz    x9, #2, .Ltimer_expired
    // QEMU may wake WFI for unrelated virtual events. Recheck the timer and
    // sleep again; reject a wake that exceeds the counter-based deadline.
    mrs     x23, CNTPCT_EL0
    sub     x24, x23, x21
    mov     x9, #1000               // QEMU host scheduling bound: 1 second.
    mul     x9, x20, x9
    cmp     x24, x9
    b.hi    fail_late
    b       .Lwait_timer_expiry
.Ltimer_expired:
    mrs     x23, CNTPCT_EL0
    sub     x24, x23, x21
    cmp     x24, x20
    b.lo    fail_early
    mov     x9, #1000
    mul     x9, x20, x9
    cmp     x24, x9
    b.hi    fail_late

    mov     x9, #2                   // Disable and mask the local timer.
    msr     CNTP_CTL_EL0, x9
    dsb     sy

    ldr     x0, =pass_message
    bl      semihost_write0
    mov     x0, #0x20
    ldr     x1, =exit_success
    hlt     #0xf000
    wfe
    b       .-4

fail_profile:
    ldr     x0, =msg_profile
    b       fail
fail_frequency:
    ldr     x0, =msg_frequency
    b       fail
fail_early:
    ldr     x9, =2
    msr     CNTP_CTL_EL0, x9
    ldr     x0, =msg_early
    b       fail
fail_late:
    ldr     x9, =2
    msr     CNTP_CTL_EL0, x9
    ldr     x0, =msg_late
    b       fail
fail:
    bl      semihost_write0
    mov     x0, #0x20
    ldr     x1, =exit_failure
    hlt     #0xf000
    wfe
    b       .-4

semihost_write0:
    mov     x1, x0
    mov     x0, #4
    hlt     #0xf000
    ret

.section .rodata
pass_message: .asciz "TIMER_WFI_PPI_PASS\n"
msg_profile: .asciz "TIMER_WFI_FAIL_PROFILE\n"
msg_frequency: .asciz "TIMER_WFI_FAIL_FREQUENCY\n"
msg_early: .asciz "TIMER_WFI_FAIL_EARLY_OR_NO_IRQ\n"
msg_late: .asciz "TIMER_WFI_FAIL_LATE\n"
.balign 8
exit_success: .xword 0x20026, 0
exit_failure: .xword 0x20026, 1

.section .bss
.balign 16
    .zero 4096
stack_top:
timer_el1_stack_top:
