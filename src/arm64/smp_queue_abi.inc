// SPDX-License-Identifier: Apache-2.0
// Fixed SPSC queue ABI. Queue memory is CPU-owned and cache coherent.
.ifndef SMP_QUEUE_ABI_INC
.equ SMP_QUEUE_ABI_INC, 1
.equ K18_SMPQ_MAGIC,            0x3151455538314b
.equ K18_SMPQ_VERSION,          1
.equ K18_SMPQ_CAPACITY,         8
.equ K18_SMPQ_MASK,             (K18_SMPQ_CAPACITY - 1)
.equ K18_SMPQ_CACHELINE,         64
.equ K18_SMPQ_MSG_BYTES,        64
.equ K18_SMPQ_HEADER_BYTES,     192
.equ K18_SMPQ_BYTES,            (K18_SMPQ_HEADER_BYTES + K18_SMPQ_CAPACITY * K18_SMPQ_MSG_BYTES)
.equ K18_SMPQ_MAGIC_OFF,        0
.equ K18_SMPQ_VERSION_OFF,      8
.equ K18_SMPQ_CAPACITY_OFF,     12
.equ K18_SMPQ_GENERATION_OFF,   16
.equ K18_SMPQ_PRODUCER_OFF,     64
.equ K18_SMPQ_CONSUMER_OFF,     128
.equ K18_SMPQ_ENTRIES_OFF,      192
.equ K18_SMPQ_MSG_QUEUE_GEN,    0
.equ K18_SMPQ_MSG_CLIENT_GEN,   8
.equ K18_SMPQ_MSG_TYPE,         16
.equ K18_SMPQ_MSG_LENGTH,       20
.equ K18_SMPQ_MSG_PAYLOAD,      24
.equ K18_SMPQ_MSG_PAYLOAD_MAX,  40
.equ K18_SMPQ_OK,               0
.equ K18_SMPQ_FULL,             1
.equ K18_SMPQ_EMPTY,            2
.equ K18_SMPQ_STALE,             3
.equ K18_SMPQ_INVALID,          4
.if K18_SMPQ_CAPACITY < 2 || (K18_SMPQ_CAPACITY & K18_SMPQ_MASK) != 0
.error "SMP queue capacity must be a power of two"
.endif
.if K18_SMPQ_ENTRIES_OFF != K18_SMPQ_HEADER_BYTES || K18_SMPQ_MSG_PAYLOAD + K18_SMPQ_MSG_PAYLOAD_MAX != K18_SMPQ_MSG_BYTES
.error "SMP queue ABI size mismatch"
.endif
// k18_smp_queue_init(x0=queue,x1=nonzero_generation) -> x0 status
// k18_smp_queue_push(x0=queue,x1=generation,x2=message64) -> x0 status
// k18_smp_queue_pop(x0=queue,x1=generation,x2=message64_out) -> x0 status
.endif
