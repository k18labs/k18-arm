// SPDX-License-Identifier: Apache-2.0
// Private assembly ABI for the staged virtio-mmio transport.
.ifndef K18_VIRTIO_MMIO_ABI_INC
.equ K18_VIRTIO_MMIO_ABI_INC, 1

.equ K18_VMIO_APERTURE_MIN,        0x100
.equ K18_VMIO_MAX_POLL_READS,      4096
.equ K18_VMIO_MAX_QUEUE_SIZE,      256
.equ K18_VMIO_MIN_QUEUE_SIZE,      2

.equ K18_VMIO_REG_MAGIC,           0x000
.equ K18_VMIO_REG_VERSION,         0x004
.equ K18_VMIO_REG_DEVICE_ID,       0x008
.equ K18_VMIO_REG_VENDOR_ID,       0x00c
.equ K18_VMIO_REG_DEVICE_FEATURES, 0x010
.equ K18_VMIO_REG_DEVICE_FEATURES_SEL, 0x014
.equ K18_VMIO_REG_DRIVER_FEATURES, 0x020
.equ K18_VMIO_REG_DRIVER_FEATURES_SEL, 0x024
.equ K18_VMIO_REG_QUEUE_SEL,       0x030
.equ K18_VMIO_REG_QUEUE_NUM_MAX,   0x034
.equ K18_VMIO_REG_QUEUE_NUM,       0x038
.equ K18_VMIO_REG_QUEUE_READY,     0x044
.equ K18_VMIO_REG_STATUS,          0x070
.equ K18_VMIO_REG_QUEUE_NOTIFY,    0x050
.equ K18_VMIO_REG_QUEUE_DESC_LOW,  0x080
.equ K18_VMIO_REG_QUEUE_DESC_HIGH, 0x084
.equ K18_VMIO_REG_QUEUE_AVAIL_LOW, 0x090
.equ K18_VMIO_REG_QUEUE_AVAIL_HIGH,0x094
.equ K18_VMIO_REG_QUEUE_USED_LOW,  0x0a0
.equ K18_VMIO_REG_QUEUE_USED_HIGH, 0x0a4

.equ K18_VMIO_MAGIC,               0x74726976
.equ K18_VMIO_VERSION_2,           2
.equ K18_VMIO_DEVICE_NET,          1
.equ K18_VMIO_FEATURE_VERSION_1,   (1 << 0) // Feature bit 32.
.equ K18_VMIO_NET_F_MAC,           (1 << 5) // virtio-net device feature bit 5.
.equ K18_VMIO_NET_F_MRG_RXBUF,     (1 << 15) // virtio-net mergeable RX buffers.

.equ K18_VMIO_STATUS_ACK,          (1 << 0)
.equ K18_VMIO_STATUS_DRIVER,       (1 << 1)
.equ K18_VMIO_STATUS_DRIVER_OK,    (1 << 2)
.equ K18_VMIO_STATUS_FEATURES_OK,  (1 << 3)
.equ K18_VMIO_STATUS_NEEDS_RESET,  (1 << 6)
.equ K18_VMIO_STATUS_FAILED,       (1 << 7)
.equ K18_VMIO_STATUS_NEGOTIATING,  0x0b

// Backend vector: ctx, read32, write32, counter_read.
// read32(ctx, offset) -> x0=value, x1=zero or error.
// write32(ctx, offset, value) -> x0=zero or error.
// counter_read(ctx) -> x0=ticks, x1=zero or error.
.equ K18_VMIO_OPS_CTX,             0
.equ K18_VMIO_OPS_READ32,          8
.equ K18_VMIO_OPS_WRITE32,         16
.equ K18_VMIO_OPS_COUNTER,         24
.equ K18_VMIO_OPS_BYTES,           32

// Authorization context is assembled only from the validated platform and
// MMU output records; candidate ranges and DMA coherency are checked in code.
.equ K18_VMIO_AUTH_PLATFORM,       0
.equ K18_VMIO_AUTH_MMU,             8
.equ K18_VMIO_AUTH_CANDIDATE,      16
.equ K18_VMIO_AUTH_BYTES,          24

// Transport state output, zeroed on any failure. Init stops at FEATURES_OK.
// Queue activation stores validated platform/MMU proof pointers and only then
// may set queue-ready and DRIVER_OK through the injected backend.
.equ K18_VMIO_STATE_BYTES,         64
.equ K18_VMIO_STATE_STATUS,        0
.equ K18_VMIO_STATE_ERROR,         4
.equ K18_VMIO_STATE_VENDOR,        8
.equ K18_VMIO_STATE_FEATURES_LO,   16
.equ K18_VMIO_STATE_FEATURES_HI,   20
.equ K18_VMIO_STATE_OPS,           24
.equ K18_VMIO_STATE_APERTURE,      32
.equ K18_VMIO_STATE_PLATFORM_PROOF, 40
.equ K18_VMIO_STATE_MMU_PROOF,     48
.equ K18_VMIO_STATE_CANDIDATE,     56
.equ K18_VMIO_STATE_RESET_PROOF,   60 // exact marker set only by a confirmed status-zero reset
.equ K18_VMIO_RESET_CONFIRMED,     0x52535430 // "RST0"

.equ K18_VMIO_OK,                  0
.equ K18_VMIO_ERR_ARGUMENT,        1
.equ K18_VMIO_ERR_BACKEND,         2
.equ K18_VMIO_ERR_TIMEOUT,         3
.equ K18_VMIO_ERR_IDENTITY,        4
.equ K18_VMIO_ERR_FEATURES,        5
.equ K18_VMIO_ERR_STATUS,          6
.equ K18_VMIO_ERR_QUEUE,           7
.equ K18_VMIO_ERR_NOTIFY,          8
.equ K18_VMIO_ERR_OWNER,           9
.equ K18_VMIO_ERR_INDEX,           10
.equ K18_VMIO_ERR_LENGTH,          11
.equ K18_VMIO_ERR_STATE,           12
.equ K18_VMIO_ERR_AUTH,            13

// k18_virtio_queue_notify(state, queue_index, queue_notify_off, multiplier)
// writes the checked queue notify register through the injected backend only.
// k18_virtio_queue_submit_guarded(queue, descriptor, avail, avail_record,
// deadline_ptr) checks k18_clock_read before ownership commit and again after
// NEXT_AVAIL changes, immediately before publishing avail.idx. At/after
// deadline it restores NEXT_AVAIL, outstanding/descriptor ownership, and the
// staged ring slot, then returns K18_VMIO_ERR_TIMEOUT without publishing.
// k18_virtio_mmio_reset(state, timeout_ticks) resets the whole device with a
// bounded counter deadline. On success status becomes zero; callers must run
// init and queue activation again. DMA ownership is intentionally not reclaimed
// by this API; buffers stay unavailable until their own safe reclaim path runs.

// Queue layout output: desc/avail/used byte lengths, each 64-bit.
.equ K18_VMIO_LAYOUT_BYTES,        24

// Queue ownership state. owners[id] is 0=CPU, 1=device; capacities are u32.
.equ K18_VMIO_Q_SIZE,              0 // u16, power of two
.equ K18_VMIO_Q_LAST_USED,         2 // u16
.equ K18_VMIO_Q_OUTSTANDING,       4 // u16
.equ K18_VMIO_Q_NEXT_AVAIL,        6 // u16 for shared-ring submission
.equ K18_VMIO_Q_OWNERS,            8 // pointer to size bytes
.equ K18_VMIO_Q_CAPACITIES,        16 // pointer to size u32s
.equ K18_VMIO_Q_STATE_BYTES,       24

// Queue setup input: two 32-byte records, RX index 0 then TX index 1.
.equ K18_VMIO_QCFG_BYTES,          32
.equ K18_VMIO_QCFG_INDEX,          0  // u32
.equ K18_VMIO_QCFG_SIZE,           4  // u32
.equ K18_VMIO_QCFG_DESC_REC,       8  // DMA record pointer
.equ K18_VMIO_QCFG_AVAIL_REC,      16
.equ K18_VMIO_QCFG_USED_REC,       24

.endif
