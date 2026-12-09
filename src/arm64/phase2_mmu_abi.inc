// SPDX-License-Identifier: Apache-2.0
// Private Task 5 translation-table output. Addresses are physical unless named VA.
.ifndef PHASE2_MMU_ABI_INC
.equ PHASE2_MMU_ABI_INC, 1

.equ K18_MMU_ABI_VERSION,             2
.equ K18_MMU_PAGE_SHIFT,              12
.equ K18_MMU_PAGE_BYTES,              4096
.equ K18_MMU_VA_BITS,                 39
.equ K18_MMU_MAX_PA_BITS,             52
.equ K18_MMU_MAX_TABLE_PAGES,         512
.equ K18_MMU_OUT_BYTES,               640

.equ K18_MMU_OUT_MAGIC,               0
.equ K18_MMU_OUT_VERSION,             8
.equ K18_MMU_OUT_STATUS,              12
.equ K18_MMU_OUT_TTBR0,               16
.equ K18_MMU_OUT_TCR,                 24
.equ K18_MMU_OUT_MAIR,                32
.equ K18_MMU_OUT_PARANGE,             40
.equ K18_MMU_OUT_PA_BITS,             44
.equ K18_MMU_OUT_TABLE_COUNT,         48
.equ K18_MMU_OUT_MAPPING_COUNT,       52
.equ K18_MMU_OUT_STACK_GUARD_BASE,    56
.equ K18_MMU_OUT_EXCEPTION_GUARD_BASE,64
.equ K18_MMU_OUT_STACK_GUARD_BYTES,   72
.equ K18_MMU_OUT_EXCEPTION_GUARD_BYTES,80
.equ K18_MMU_OUT_RESERVED,            88
.equ K18_MMU_OUT_ALLOWED_EXTENTS,     96
.equ K18_MMU_OUT_ALLOWED_COUNT,       104
.equ K18_MMU_OUT_VIRTIO_COUNT,         88
.equ K18_MMU_OUT_AUTH_RECORD_VERSION, 92
.equ K18_MMU_OUT_VIRTIO_OFFSET,       112
.equ K18_MMU_OUT_VIRTIO_RECORD_BYTES,  16
.equ K18_MMU_OUT_MAX_VIRTIO,           32
.equ K18_MMU_AUTH_RECORD_VERSION,       1

.equ K18_MMU_MAGIC,                   0x31554d38314b
.equ K18_MMU_TEST_MAGIC,              0x31545345544d3831
.equ K18_MMU_STATUS_OK,               0
.equ K18_MMU_STATUS_ARGUMENT,         1
.equ K18_MMU_STATUS_BOOT_INFO,        2
.equ K18_MMU_STATUS_PLATFORM,         3
.equ K18_MMU_STATUS_MEMORY,           4
.equ K18_MMU_STATUS_PA_WIDTH,         5
.equ K18_MMU_STATUS_RANGE,            6
.equ K18_MMU_STATUS_TABLES,           7
.equ K18_MMU_STATUS_CONFLICT,         8
.equ K18_MMU_STATUS_WX,               9
.equ K18_MMU_STATUS_MMU_ENABLED,      10

.equ K18_MMU_GUARD_BYTES,             4096
// Reserved high-VA guard windows. Task 5 does not map stack aliases.
.equ K18_MMU_KERNEL_GUARD_VA,         0x7ff0000000
.equ K18_MMU_EXCEPTION_GUARD_VA,      0x7ff1000000

.equ K18_MMU_NORMAL_RW_XN,            0
.equ K18_MMU_NORMAL_RO_XN,            1
.equ K18_MMU_NORMAL_RX,               2
.equ K18_MMU_DEVICE_RW_XN,            3

.endif
