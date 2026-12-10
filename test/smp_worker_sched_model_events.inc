// SPDX-License-Identifier: Apache-2.0
// Test-only sticky event register for the secondary's WFE/SEV protocol.
#define K18_SMP_SCHED_MODEL_EVENTS 1
#define K18_SMP_SCHED_WAIT(site) model_event_wait site
#ifndef K18_SMP_SCHED_NOTIFY
#define K18_SMP_SCHED_NOTIFY model_event_notify
#endif
#define K18_SMP_DISPATCH_WORKER_NOTIFY model_event_notify
#define K18_SMP_DISPATCH_TX_NOTIFY model_tx_notify

.equ MODEL_WAIT_DISABLED, 1
.equ MODEL_WAIT_IDLE, 2
.equ MODEL_WAIT_WORK, 3

.macro model_event_notify
    ldr     x16, =model_event
    mov     w17, #1
    stlr    w17, [x16]
.endm

.macro model_tx_notify
    ldr     x16, =model_tx_events
    ldr     w17, [x16]
    add     w17, w17, #1
    stlr    w17, [x16]
.endm

.macro model_event_wait site
    .if \site == 1
    cmp     x0, #K18_SMP_WORKER_IDLE
    b.ne    2f
    // Stop between the empty probe and event consumption so CPU0 can
    // publish precisely in this window. Only the test can arm the stop.
    ldr     x16, =model_pause
    ldar    w17, [x16]
    cbz     w17, 2f
    ldr     x17, =secondary_services
    ldar    w17, [x17]
    cmp     w17, #2
    b.ne    2f
    mov     w17, #2
    stlr    w17, [x16]
1:  ldar    w17, [x16]
    cbnz    w17, 1b
    .endif
2:  ldr     x15, =model_wait_state
    .if \site == 0
    mov     w17, #MODEL_WAIT_DISABLED
    .else
    cmp     x0, #K18_SMP_WORKER_IDLE
    mov     w16, #MODEL_WAIT_IDLE
    mov     w17, #MODEL_WAIT_WORK
    csel    w17, w16, w17, eq
    .endif
    stlr    w17, [x15]
    ldr     x16, =model_event
3:  ldaxr   w17, [x16]
    cbz     w17, 3b
    stlxr   w17, wzr, [x16]
    cbnz    w17, 3b
    stlr    wzr, [x15]
.endm
