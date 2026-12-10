// SPDX-License-Identifier: Apache-2.0
#include "net_runtime_abi.inc"
#include "net_smp_product_abi.inc"
#include "smp_abi.inc"
#include "virtio_mmio_abi.inc"

.section .text.boot,"ax"
.global _start
_start:
    msr     daifset, #15
    adrp    x9, test_stack_top
    add     x9, x9, :lo12:test_stack_top
    mov     sp, x9
    ldr     x9, =K18_SMP_BINDING_TAG
    msr     tpidr_el1, x9
    bl      test_init_state
    mov     x0, #K18_VMIO_ERR_BACKEND
    bl      test_reset_failure
    cbnz    x0, .Lmodel_fail
    ldr     x0, =msg_backend_pass
    bl      semihost_write0
    bl      test_init_state
    mov     x0, #K18_VMIO_ERR_TIMEOUT
    bl      test_reset_failure
    cbz     x0, .Lmodel_pass
.Lmodel_fail:
    ldr     x0, =msg_fail
    bl      semihost_write0
    mov     x0, #0x20
    ldr     x1, =exit_failure
    hlt     #0xf000
1:  wfe
    b       1b
.Lmodel_pass:
    ldr     x0, =msg_pass
    bl      semihost_write0
    mov     x0, #0x20
    ldr     x1, =exit_success
    hlt     #0xf000
2:  wfe
    b       2b

semihost_write0:
    mov     x1, x0
    mov     x0, #4
    hlt     #0xf000
    ret

test_init_state:
    adrp    x9, k18_net_runtime_state
    add     x9, x9, :lo12:k18_net_runtime_state
    mov     x10, #134
.Lzero_runtime_state:
    str     xzr, [x9], #8
    subs    x10, x10, #1
    b.ne    .Lzero_runtime_state
    adrp    x9, k18_smp_state
    add     x9, x9, :lo12:k18_smp_state
    ldr     x10, =K18_SMP_MAGIC
    str     x10, [x9, #K18_SMP_MAGIC_OFFSET]
    mov     w10, #K18_SMP_VERSION
    str     w10, [x9, #K18_SMP_VERSION_OFFSET]
    str     wzr, [x9, #K18_SMP_BOOT_SLOT_OFFSET]
    mrs     x10, MPIDR_EL1
    str     x10, [x9, #K18_SMP_CPUS_OFFSET + K18_SMP_CPU_MPIDR]

    adrp    x9, k18_net_smp_product_state
    add     x9, x9, :lo12:k18_net_smp_product_state
    ldr     x10, =K18_NET_SMP_PRODUCT_MAGIC
    str     x10, [x9, #K18_NET_SMP_PRODUCT_MAGIC_OFF]
    mov     w10, #K18_NET_SMP_PRODUCT_VERSION
    str     w10, [x9, #K18_NET_SMP_PRODUCT_VERSION_OFF]
    mov     x10, #0x1234
    str     x10, [x9, #K18_NET_SMP_PRODUCT_QGEN_OFF]

    adrp    x9, k18_net_runtime_state
    add     x9, x9, :lo12:k18_net_runtime_state
    ldr     x10, =K18_NETRT_MAGIC
    str     x10, [x9, #K18_NETRT_ST_MAGIC]
    mov     w10, #K18_NETRT_VERSION
    str     w10, [x9, #K18_NETRT_ST_VERSION]
    mov     w10, #K18_NETRT_LEASE_BOUND
    str     w10, [x9, #K18_NETRT_ST_STATUS]
    mov     w10, #1
    str     w10, [x9, #K18_NETRT_ST_DRIVER_OK]
    str     w10, [x9, #K18_NETRT_ST_DMA_EPOCH]
    ldr     w10, =1000000
    str     w10, [x9, #K18_NETRT_ST_TICK_HZ]
    mov     x10, #0x5a5
    str     x10, [x9, #K18_NETRT_ST_LEASE]
    str     x10, [x9, #K18_NETRT_ST_LEASE + 8]
    mov     x11, #0
.Lfill_records:
    cmp     x11, #8
    b.hs    .Lfill_banks
    add     x12, x9, #K18_NETRT_ST_DMA_RECORDS
    add     x13, x11, #0x40
    str     x13, [x12, x11, lsl #3]
    add     x12, x9, #K18_NETRT_ST_DMA_BANKS
    add     x13, x11, #0x80
    str     x13, [x12, x11, lsl #3]
    add     x11, x11, #1
    b       .Lfill_records
.Lfill_banks:
    adrp    x9, pause_call_count
    add     x9, x9, :lo12:pause_call_count
    stp     xzr, xzr, [x9]
    str     wzr, [x9, #8]
    ret

// The actual coordinator calls the successful pause stub and then encounters
// a failed reset. Its rekey and allocator successors must remain unreachable.
test_reset_failure:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    mov     x20, x0
    adrp    x19, reset_error_code
    add     x19, x19, :lo12:reset_error_code
    str     w20, [x19]
    adrp    x19, k18_net_runtime_state
    add     x19, x19, :lo12:k18_net_runtime_state
    mov     x0, x19
    mov     x1, #100
    bl      k18_net_runtime_recover
    cmp     x0, #K18_NETRT_ERR_RECOVERY
    b.ne    .Lcheck_fail
    cbnz    x1, .Lcheck_fail
    ldr     w9, [x19, #K18_NETRT_ST_STATUS]
    cmp     w9, #K18_NETRT_DISABLED
    b.ne    .Lcheck_fail
    ldr     w9, [x19, #K18_NETRT_ST_ERROR]
    cmp     w9, #K18_NETRT_ERR_RECOVERY
    b.ne    .Lcheck_fail
    ldr     w9, [x19, #K18_NETRT_ST_RECOVERY_LOCKED]
    cmp     w9, #1
    b.ne    .Lcheck_fail
    ldr     w9, [x19, #K18_NETRT_ST_DRIVER_OK]
    cbnz    w9, .Lcheck_fail
    ldr     w9, [x19, #K18_NETRT_ST_QUIESCE_RESET_ATTEMPTED]
    cmp     w9, #1
    b.ne    .Lcheck_fail
    ldr     w9, [x19, #K18_NETRT_ST_QUIESCE_RESET_RESULT]
    cmp     w9, w20
    b.ne    .Lcheck_fail
    ldr     w9, [x19, #K18_NETRT_ST_DMA_EPOCH]
    cmp     w9, #1
    b.ne    .Lcheck_fail
    ldp     x9, x10, [x19, #K18_NETRT_ST_LEASE]
    orr     x9, x9, x10
    cbnz    x9, .Lcheck_fail

    mov     x11, #0
.Lcheck_old_records:
    cmp     x11, #8
    b.hs    .Lcheck_counters
    add     x12, x19, #K18_NETRT_ST_DMA_RECORDS
    ldr     x9, [x12, x11, lsl #3]
    add     x10, x11, #0x40
    cmp     x9, x10
    b.ne    .Lcheck_fail
    add     x12, x19, #K18_NETRT_ST_DMA_BANKS
    ldr     x9, [x12, x11, lsl #3]
    add     x10, x11, #0x80
    cmp     x9, x10
    b.ne    .Lcheck_fail
    add     x11, x11, #1
    b       .Lcheck_old_records
.Lcheck_counters:
    adrp    x9, pause_call_count
    add     x9, x9, :lo12:pause_call_count
    ldr     w10, [x9]
    cmp     w10, #1
    b.ne    .Lcheck_fail
    adrp    x9, reset_call_count
    add     x9, x9, :lo12:reset_call_count
    ldr     w10, [x9]
    cmp     w10, #1
    b.ne    .Lcheck_fail
    adrp    x9, rekey_call_count
    add     x9, x9, :lo12:rekey_call_count
    ldr     w10, [x9]
    cbnz    w10, .Lcheck_fail
    mov     x0, xzr
    b       .Lcheck_return
.Lcheck_fail:
    mov     x0, #1
.Lcheck_return:
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret

.global k18_net_smp_product_pause
k18_net_smp_product_pause:
    adrp    x9, pause_call_count
    add     x9, x9, :lo12:pause_call_count
    ldr     w10, [x9]
    add     w10, w10, #1
    str     w10, [x9]
    mov     x0, #K18_NET_SMP_PRODUCT_OK
    ret

.global k18_virtio_mmio_reset
k18_virtio_mmio_reset:
    adrp    x9, reset_call_count
    add     x9, x9, :lo12:reset_call_count
    ldr     w10, [x9]
    add     w10, w10, #1
    str     w10, [x9]
    adrp    x9, reset_error_code
    add     x9, x9, :lo12:reset_error_code
    ldr     w0, [x9]
    ret

.global k18_net_smp_product_rekey
k18_net_smp_product_rekey:
    adrp    x9, rekey_call_count
    add     x9, x9, :lo12:rekey_call_count
    ldr     w10, [x9]
    add     w10, w10, #1
    str     w10, [x9]
    mov     x0, #K18_NET_SMP_PRODUCT_OK
    mov     x1, #0x1235
    ret

.section .rodata,"a"
msg_pass: .asciz "NETRT_RECOVERY_FAILURE_MODEL_PASS\n"
msg_fail: .asciz "NETRT_RECOVERY_FAILURE_MODEL_FAIL\n"
msg_backend_pass: .asciz "NETRT_RECOVERY_BACKEND_FAILURE_PASS\n"

.section .bss,"aw",%nobits
.balign 16
test_stack: .zero 4096
test_stack_top:
.balign 16
.global k18_smp_state
k18_smp_state: .zero K18_SMP_STATE_BYTES
.balign 16
.global k18_net_smp_product_state
k18_net_smp_product_state: .zero K18_NET_SMP_PRODUCT_STATE_BYTES
.balign 8
pause_call_count: .zero 4
reset_call_count: .zero 4
rekey_call_count: .zero 4
reset_error_code: .zero 4
.balign 8
.section .data,"aw"
exit_success: .xword 0x20026, 0
exit_failure: .xword 0x20023, 1
