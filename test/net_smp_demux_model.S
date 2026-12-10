// SPDX-License-Identifier: Apache-2.0
#include "net_client_abi.inc"
#include "net_service_worker_abi.inc"

.equ DEMUX_QGEN, 0x77
.equ DEMUX_OK, 0
.equ DEMUX_INVALID, 1
.equ DEMUX_DROP, 2
.equ DEMUX_NOT_FOUND, 3
.equ DEMUX_BUSY, 4
.equ DEMUX_WORKER, 5
.equ DEMUX_PREFLIGHT_STATUS, 6
.equ DEMUX_PREFLIGHT_EMPTY, 7
.equ DEMUX_LOOKUP_ERROR, 8

.section .text.boot,"ax"
.balign 4
.global _start
_start:
    msr     daifset, #15
    ldr     x9, =model_stack_top
    mov     sp, x9
    bl      k18_net_client_table_init
    cbnz    x0, fail_init
    // The worker parser preflights an unknown bare SYN. Bad checksums fail
    // before tuple acquire, so neither row nor the generation counter moves.
    ldr     x0, =bad_syn
    mov     x1, #54
    bl      copy_model_input
    mov     x1, #54
    mov     x2, #100
    mov     x3, #1
    mov     x4, #DEMUX_QGEN
    bl      model_demux_ipv4
    cbz     x0, fail_bad_syn
    bl      assert_no_clients
    cbnz    x0, fail_bad_syn

    // A valid SYN allocates once, initializes that row's worker context, and
    // returns a SYN-ACK. Its owner and both independent generations are stable.
    ldr     x0, =good_syn
    mov     x1, #54
    bl      copy_model_input
    mov     x1, #54
    mov     x2, #101
    mov     x3, #1
    mov     x4, #DEMUX_QGEN
    bl      model_demux_ipv4
    cmp     x0, #DEMUX_DROP
    b.eq    fail_valid_worker_drop
    cmp     x0, #DEMUX_INVALID
    b.eq    fail_valid_parse
    cmp     x0, #DEMUX_WORKER
    b.ne    .Lvalid_syn_status_ready
    cbz     x1, fail_valid_worker_init
    cmp     x1, #K18_NET_WORKER_DROP
    b.eq    fail_actual_worker_drop
    cmp     x1, #K18_NET_WORKER_STATE
    b.eq    fail_actual_worker_state
    cmp     x1, #K18_NET_WORKER_ARGUMENT
    b.eq    fail_actual_worker_argument
    b       fail_valid_worker_init
.Lvalid_syn_status_ready:
    cmp     x0, #DEMUX_PREFLIGHT_STATUS
    b.eq    fail_preflight_status
    cmp     x0, #DEMUX_PREFLIGHT_EMPTY
    b.eq    fail_preflight_empty
    cmp     x0, #DEMUX_LOOKUP_ERROR
    b.eq    fail_lookup_error
    cmp     x0, #DEMUX_NOT_FOUND
    b.eq    fail_valid_not_found
    cbnz    x0, fail_valid_syn
    cmp     x1, #54
    b.lo    fail_synack
    cbnz    x2, fail_identity
    cmp     x3, #1
    b.ne    fail_identity
    cmp     x4, #1
    b.ne    fail_identity
    cmp     x5, #DEMUX_QGEN
    b.ne    fail_identity
    bl      assert_one_client
    cbnz    x0, fail_valid_syn

    // Established ACK is routed by lookup to the original worker even when
    // CPU0 asks for worker zero. It must not consume another client slot.
    ldr     x0, =good_ack
    mov     x1, #54
    bl      copy_model_input
    mov     x1, #54
    mov     x2, #102
    mov     x3, #0
    mov     x4, #DEMUX_QGEN
    bl      model_demux_ipv4
    cbnz    x0, fail_established
    cbnz    x1, fail_ack_output
    cbnz    x2, fail_identity
    cmp     x3, #1
    b.ne    fail_identity
    cmp     x4, #1
    b.ne    fail_identity
    cmp     x5, #DEMUX_QGEN
    b.ne    fail_identity
    bl      assert_one_client
    cbnz    x0, fail_established

    // A tuple miss carrying a non-SYN cannot allocate a connection.
    ldr     x0, =unknown_ack
    mov     x1, #54
    bl      copy_model_input
    mov     x1, #54
    mov     x2, #103
    mov     x3, #1
    mov     x4, #DEMUX_QGEN
    bl      model_demux_ipv4
    cmp     x0, #DEMUX_NOT_FOUND
    b.ne    fail_unknown
    bl      assert_one_client
    cbnz    x0, fail_unknown

    ldr     x0, =msg_pass
    bl      semihost_write0
    mov     x0, #0
    b       exit

// Isolated CPU0 copied-frame demux. It intentionally has no production caller.
// x0=aligned frame,x1=len,x2=now,x3=preferred new-client worker,x4=qgen
// -> x0=status,x1=output length,x2=client slot,x3=client generation,
//    x4=sticky worker,x5=queue generation.
.global model_demux_ipv4
model_demux_ipv4:
    stp     x29, x30, [sp, #-112]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    stp     x21, x22, [sp, #32]
    stp     x23, x24, [sp, #48]
    stp     x25, x26, [sp, #64]
    stp     x27, x28, [sp, #80]
    stp     x17, x18, [sp, #96]
    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    cmp     x20, #K18_NET_WORKER_MIN_FRAME
    b.lo    .Ldemux_invalid
    cmp     x20, #K18_NET_WORKER_MAX_FRAME
    b.hi    .Ldemux_invalid
    tst     x19, #1
    b.ne    .Ldemux_invalid
    ldrh    w9, [x19, #12]
    cmp     w9, #8
    b.ne    .Ldemux_invalid
    ldrb    w9, [x19, #14]
    cmp     w9, #0x45
    b.ne    .Ldemux_invalid
    ldrb    w9, [x19, #23]
    cmp     w9, #6
    b.ne    .Ldemux_invalid
    ldrh    w9, [x19, #16]
    rev16   w9, w9
    cmp     w9, #40
    b.lo    .Ldemux_invalid
    sub     x10, x20, #14
    cmp     x9, x10
    b.hi    .Ldemux_invalid
    ldrh    w10, [x19, #20]
    rev16   w10, w10
    tst     w10, #0x3fff
    b.ne    .Ldemux_invalid
    ldrb    w10, [x19, #46]
    lsr     w10, w10, #4
    and     w10, w10, #15
    cmp     w10, #5
    b.lo    .Ldemux_invalid
    lsl     w10, w10, #2
    sub     w11, w9, #20
    cmp     w10, w11
    b.hi    .Ldemux_invalid
    ldrh    w10, [x19, #34]
    rev16   w10, w10
    cbz     w10, .Ldemux_invalid
    mov     x27, x10
    ldrh    w10, [x19, #36]
    rev16   w10, w10
    cbz     w10, .Ldemux_invalid
    mov     x26, x10
    ldrb    w10, [x19, #47]
    and     w10, w10, #0x3f // exact bare SYN; ECE/CWR remain permitted
    cmp     w10, #0x02
    cset    x28, eq

    mov     x0, #K18_NET_CLIENT_IPV4
    add     x1, x19, #30
    mov     x2, x26
    add     x3, x19, #26
    mov     x4, x27
    mov     x5, xzr
    bl      k18_net_client_lookup
    cmp     x0, #K18_NET_CLIENT_OK
    b.eq    .Ldemux_found
    cmp     x0, #K18_NET_CLIENT_BUSY
    b.eq    .Ldemux_busy
    cmp     x0, #K18_NET_CLIENT_NOT_FOUND
    b.ne    .Ldemux_lookup_error
    cbz     x28, .Ldemux_missing

    // Preflight checksums and TCP SYN semantics in disposable state so a
    // malformed packet cannot reserve a client generation.
    ldr     x0, =demux_preflight_state
    mov     x1, x19
    mov     x2, x26
    mov     x3, x27
    bl      .Ldemux_configure
    cbnz    x0, .Ldemux_worker_error
    ldr     x0, =demux_preflight_state
    mov     x1, x19
    mov     x2, x20
    mov     x3, x21
    ldr     x4, =demux_preflight_output
    mov     x5, #K18_NET_WORKER_MAX_FRAME
    bl      k18_net_service_worker_step
    cbnz    x0, .Ldemux_preflight_status
    cbz     x1, .Ldemux_preflight_empty

    mov     x0, #K18_NET_CLIENT_IPV4
    add     x1, x19, #30
    mov     x2, x26
    add     x3, x19, #26
    mov     x4, x27
    mov     x5, x22
    mov     x6, x23
    bl      k18_net_client_acquire
    cbnz    x0, .Ldemux_client_error
    mov     x24, x1
    mov     x25, x2
    mov     x26, x3
    mov     x27, x4
    mov     x28, #1
    b       .Ldemux_context

.Ldemux_found:
    mov     x24, x1
    mov     x25, x2
    mov     x26, x3
    mov     x27, x4
    mov     x28, xzr
.Ldemux_context:
    mov     x0, x24
    mov     x1, x25
    bl      k18_net_client_context
    cbnz    x0, .Ldemux_client_error
    mov     x17, x1
    mov     x0, x24
    mov     x1, x25
    mov     x2, x27
    bl      k18_net_client_completion_valid
    cbnz    x0, .Ldemux_client_error
    cbz     x28, .Ldemux_step
    mov     x0, x17
    mov     x1, x19
    mov     x2, x26 // overwritten with packet local port below
    mov     x3, x27 // overwritten with packet remote port below
    ldrh    w2, [x19, #36]
    rev16   w2, w2
    ldrh    w3, [x19, #34]
    rev16   w3, w3
    bl      .Ldemux_configure
    cbnz    x0, .Ldemux_worker_error
.Ldemux_step:
    mov     x0, x17
    mov     x1, x19
    mov     x2, x20
    mov     x3, x21
    ldr     x4, =demux_worker_output
    mov     x5, #K18_NET_WORKER_MAX_FRAME
    bl      k18_net_service_worker_step
    cbnz    x0, .Ldemux_actual_worker_error
    mov     x18, x1
    mov     x0, #DEMUX_OK
    mov     x1, x18
    mov     x2, x24
    mov     x3, x25
    mov     x4, x26
    mov     x5, x27
    b       .Ldemux_return
.Ldemux_missing:
    mov     x0, #DEMUX_NOT_FOUND
    b       .Ldemux_error_return
.Ldemux_busy:
    mov     x0, #DEMUX_BUSY
    b       .Ldemux_error_return
.Ldemux_invalid:
    mov     x0, #DEMUX_INVALID
    b       .Ldemux_error_return
.Ldemux_drop:
    mov     x0, #DEMUX_DROP
    b       .Ldemux_error_return
.Ldemux_worker_error:
    mov     x0, #DEMUX_WORKER
    b       .Ldemux_error_return
.Ldemux_actual_worker_error:
    mov     x18, x0
    mov     x0, #DEMUX_WORKER
    mov     x1, x18
    mov     x2, xzr
    mov     x3, xzr
    mov     x4, xzr
    mov     x5, xzr
    b       .Ldemux_return
.Ldemux_preflight_status:
    mov     x0, #DEMUX_PREFLIGHT_STATUS
    b       .Ldemux_error_return
.Ldemux_preflight_empty:
    mov     x0, #DEMUX_PREFLIGHT_EMPTY
    b       .Ldemux_error_return
.Ldemux_lookup_error:
    mov     x0, #DEMUX_LOOKUP_ERROR
    b       .Ldemux_error_return
.Ldemux_client_error:
    mov     x0, #DEMUX_DROP
.Ldemux_error_return:
    mov     x1, xzr
    mov     x2, xzr
    mov     x3, xzr
    mov     x4, xzr
    mov     x5, xzr
.Ldemux_return:
    ldp     x17, x18, [sp, #96]
    ldp     x27, x28, [sp, #80]
    ldp     x25, x26, [sp, #64]
    ldp     x23, x24, [sp, #48]
    ldp     x21, x22, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #112
    ret

// Copy each test vector into a CPU0-owned, aligned ingress buffer before the
// demux sees it, matching the runtime RX bridge ownership boundary.
copy_model_input:
    mov     x2, x0
    mov     x3, x1
    ldr     x4, =model_input_buffer
    mov     x5, xzr
.Lcopy_model_input_loop:
    cmp     x5, x3
    b.hs    .Lcopy_model_input_done
    ldrb    w6, [x2, x5]
    strb    w6, [x4, x5]
    add     x5, x5, #1
    b       .Lcopy_model_input_loop
.Lcopy_model_input_done:
    mov     x0, x4
    ret

// Configure one fixed worker context from the packet tuple and L2 addresses.
// x0=state,x1=frame,x2=local-port,x3=peer-port.
.Ldemux_configure:
    mov     x15, x0
    mov     x14, x1
    // Preflight and newly acquired contexts start from a complete fixed-size
    // reset, independent of prior test traffic.
    mov     x9, #(K18_NET_WORKER_STATE_BYTES / 16)
    mov     x10, x15
.Ldemux_clear_worker:
    stp     xzr, xzr, [x10], #16
    subs    x9, x9, #1
    b.ne    .Ldemux_clear_worker
    ldr     x9, =K18_NET_WORKER_MAGIC
    str     x9, [x15, #K18_NET_WORKER_ST_MAGIC]
    mov     w9, #K18_NET_WORKER_VERSION
    str     w9, [x15, #K18_NET_WORKER_ST_VERSION]
    mov     w9, #4
    strb    w9, [x15, #K18_NET_WORKER_ST_FAMILY]
    strh    w2, [x15, #K18_NET_WORKER_ST_LOCAL_PORT]
    strh    w3, [x15, #K18_NET_WORKER_ST_PEER_PORT]
    mov     w9, #1500
    strh    w9, [x15, #K18_NET_WORKER_ST_MTU]
    mov     w9, #1000
    str     w9, [x15, #K18_NET_WORKER_ST_TICK_HZ]
    ldr     w9, =0x11223344
    str     w9, [x15, #K18_NET_WORKER_ST_ISS]
    add     x10, x15, #K18_NET_WORKER_ST_LOCAL_MAC
    mov     x11, x14
    mov     x12, #6
1:  ldrb    w13, [x11], #1
    strb    w13, [x10], #1
    subs    x12, x12, #1
    b.ne    1b
    add     x10, x15, #K18_NET_WORKER_ST_PEER_MAC
    add     x11, x14, #6
    mov     x12, #6
2:  ldrb    w13, [x11], #1
    strb    w13, [x10], #1
    subs    x12, x12, #1
    b.ne    2b
    add     x10, x15, #K18_NET_WORKER_ST_LOCAL_IP
    add     x11, x14, #30
    mov     x12, #4
3:  ldrb    w13, [x11], #1
    strb    w13, [x10], #1
    subs    x12, x12, #1
    b.ne    3b
    add     x10, x15, #K18_NET_WORKER_ST_PEER_IP
    add     x11, x14, #26
    mov     x12, #4
4:  ldrb    w13, [x11], #1
    strb    w13, [x10], #1
    subs    x12, x12, #1
    b.ne    4b
    mov     x0, x15
    b       k18_net_service_worker_init

assert_no_clients:
    ldr     x9, =k18_net_client_table
    ldr     x10, [x9, #K18_NET_CLIENT_H_GENERATION]
    cbnz    x10, 1f
    add     x10, x9, #K18_NET_CLIENT_ROWS
    ldr     w11, [x10, #K18_NET_CLIENT_R_STATUS]
    cbnz    w11, 1f
    add     x10, x10, #K18_NET_CLIENT_ROW_BYTES
    ldr     w11, [x10, #K18_NET_CLIENT_R_STATUS]
    cbnz    w11, 1f
    mov     x0, xzr
    ret
1:  mov     x0, #1
    ret
assert_one_client:
    ldr     x9, =k18_net_client_table
    ldr     x10, [x9, #K18_NET_CLIENT_H_GENERATION]
    cmp     x10, #1
    b.ne    1f
    add     x10, x9, #K18_NET_CLIENT_ROWS
    ldr     w11, [x10, #K18_NET_CLIENT_R_STATUS]
    cmp     w11, #K18_NET_CLIENT_ACTIVE
    b.ne    1f
    add     x10, x10, #K18_NET_CLIENT_ROW_BYTES
    ldr     w11, [x10, #K18_NET_CLIENT_R_STATUS]
    cbnz    w11, 1f
    mov     x0, xzr
    ret
1:  mov     x0, #1
    ret

.macro FAIL label, message
\label:
    ldr     x0, =\message
    bl      semihost_write0
    mov     x0, #1
    b       exit
.endm
FAIL fail_init, msg_init
FAIL fail_bad_syn, msg_bad_syn
FAIL fail_valid_syn, msg_valid_syn
FAIL fail_valid_worker_drop, msg_valid_worker_drop
FAIL fail_valid_parse, msg_valid_parse
FAIL fail_valid_worker_init, msg_valid_worker_init
FAIL fail_valid_not_found, msg_valid_not_found
FAIL fail_preflight_status, msg_preflight_status
FAIL fail_preflight_empty, msg_preflight_empty
FAIL fail_lookup_error, msg_lookup_error
FAIL fail_actual_worker_drop, msg_actual_worker_drop
FAIL fail_actual_worker_state, msg_actual_worker_state
FAIL fail_actual_worker_argument, msg_actual_worker_argument
FAIL fail_synack, msg_synack
FAIL fail_identity, msg_identity
FAIL fail_established, msg_established
FAIL fail_ack_output, msg_ack_output
FAIL fail_unknown, msg_unknown
semihost_write0:
    mov     x1, x0
    mov     x0, #4
    hlt     #0xf000
    ret
exit:
    cbnz    x0, 1f
    mov     x0, #0x20
    ldr     x1, =exit_success
    hlt     #0xf000
    b       exit
1:  mov     x0, #0x20
    ldr     x1, =exit_failure
    hlt     #0xf000
    b       exit

.section .rodata,"a"
msg_pass: .asciz "NET_SMP_DEMUX_MODEL_PASS\n"
msg_init: .asciz "NET_SMP_DEMUX_FAIL_INIT\n"
msg_bad_syn: .asciz "NET_SMP_DEMUX_FAIL_BAD_SYN_ALLOCATED_OR_ACCEPTED\n"
msg_valid_syn: .asciz "NET_SMP_DEMUX_FAIL_VALID_SYN\n"
msg_valid_worker_drop: .asciz "NET_SMP_DEMUX_FAIL_VALID_WORKER_DROP\n"
msg_valid_parse: .asciz "NET_SMP_DEMUX_FAIL_VALID_PARSE\n"
msg_valid_worker_init: .asciz "NET_SMP_DEMUX_FAIL_VALID_WORKER_INIT\n"
msg_valid_not_found: .asciz "NET_SMP_DEMUX_FAIL_VALID_NOT_FOUND\n"
msg_preflight_status: .asciz "NET_SMP_DEMUX_FAIL_PREFLIGHT_STATUS\n"
msg_preflight_empty: .asciz "NET_SMP_DEMUX_FAIL_PREFLIGHT_EMPTY\n"
msg_lookup_error: .asciz "NET_SMP_DEMUX_FAIL_LOOKUP_ERROR\n"
msg_actual_worker_drop: .asciz "NET_SMP_DEMUX_FAIL_ACTUAL_WORKER_DROP\n"
msg_actual_worker_state: .asciz "NET_SMP_DEMUX_FAIL_ACTUAL_WORKER_STATE\n"
msg_actual_worker_argument: .asciz "NET_SMP_DEMUX_FAIL_ACTUAL_WORKER_ARGUMENT\n"
msg_synack: .asciz "NET_SMP_DEMUX_FAIL_SYNACK\n"
msg_identity: .asciz "NET_SMP_DEMUX_FAIL_CLIENT_OR_WORKER_IDENTITY\n"
msg_established: .asciz "NET_SMP_DEMUX_FAIL_ESTABLISHED_LOOKUP\n"
msg_ack_output: .asciz "NET_SMP_DEMUX_FAIL_ACK_OUTPUT\n"
msg_unknown: .asciz "NET_SMP_DEMUX_FAIL_UNKNOWN_NON_SYN\n"
exit_success: .xword 0x20026, 0
exit_failure: .xword 0x20026, 1

.section .data,"aw"
.balign 16
demux_preflight_state: .zero K18_NET_WORKER_STATE_BYTES
.balign 16
demux_preflight_output: .zero K18_NET_WORKER_MAX_FRAME
.balign 16
demux_worker_output: .zero K18_NET_WORKER_MAX_FRAME

.section .bss,"aw",%nobits
.balign 64
model_stack: .zero 16384
model_stack_top:
.balign 16
model_input_buffer: .zero K18_NET_WORKER_MAX_FRAME
.global k18_net_service_state
k18_net_service_state: .zero K18_NET_SERVICE_STATE_BYTES
.balign 16
.global k18_https_product_state
k18_https_product_state: .zero K18_HTTPS_STATE_BYTES
.balign 16
.global k18_net_service_ipv6_state
k18_net_service_ipv6_state: .zero (K18_NET_CLIENT_IPV6_PRIVATE_BYTES + K18_IPV6_CONTROL_BYTES)

.include "demux_vectors.inc"
