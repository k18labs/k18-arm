// SPDX-License-Identifier: Apache-2.0
// Private bounded DMA allocator and ownership ABI. Physical and CPU addresses
// are identical under K18's identity map. The caller supplies coherency only
// after validating the platform contract; zero/unknown values fail closed.
.ifndef K18_DMA_ABI_INC
.equ K18_DMA_ABI_INC, 1

.equ K18_DMA_MAGIC,                  0x31414d4438314b
.equ K18_DMA_VERSION,                1
.equ K18_DMA_MAX_ALLOCS,             1024
.equ K18_DMA_MAX_PAGES,              1024
.equ K18_DMA_PAGE_SHIFT,             12
.equ K18_DMA_PAGE_BYTES,             4096
.equ K18_DMA_RECORD_BYTES,           64
.equ K18_DMA_RECORDS_OFFSET,         64
.equ K18_DMA_STATE_BYTES,            (K18_DMA_RECORDS_OFFSET + K18_DMA_MAX_ALLOCS * K18_DMA_RECORD_BYTES)

.equ K18_DMA_STATE_MAGIC,            0
.equ K18_DMA_STATE_VERSION,          8
.equ K18_DMA_STATE_STATUS,           12
.equ K18_DMA_STATE_COHERENCY,        16
.equ K18_DMA_STATE_LINE_BYTES,       20
.equ K18_DMA_STATE_COUNT,            24

.equ K18_DMA_REC_MAGIC,              0
.equ K18_DMA_REC_VERSION,            8
.equ K18_DMA_REC_STATUS,             12
.equ K18_DMA_REC_BASE,               16
.equ K18_DMA_REC_BYTES,              24
.equ K18_DMA_REC_PAGES,              32
.equ K18_DMA_REC_ALIGN_PAGES,        36
.equ K18_DMA_REC_OWNER,              40
.equ K18_DMA_REC_LINE_BYTES,         44
.equ K18_DMA_REC_FLAGS,              48
.equ K18_DMA_REC_MAX_PA,             56
.equ K18_DMA_REC_ACTIVE,             1

.equ K18_DMA_COHERENT,               1
.equ K18_DMA_NONCOHERENT,            2
.equ K18_DMA_OWNER_CPU,              0
.equ K18_DMA_OWNER_DEVICE_READ,      1
.equ K18_DMA_OWNER_DEVICE_WRITE,     2
.equ K18_DMA_OWNER_DEVICE_WRITE_SHARED_READ, 3
.equ K18_DMA_OWNER_DEVICE_READ_SHARED_WRITE, 4

.equ K18_DMA_STATUS_OK,              0
.equ K18_DMA_STATUS_ARGUMENT,        1
.equ K18_DMA_STATUS_NOT_INITIALIZED, 2
.equ K18_DMA_STATUS_CONFIG,          3
.equ K18_DMA_STATUS_CAPACITY,        4
.equ K18_DMA_STATUS_RANGE,           5
.equ K18_DMA_STATUS_RECORD,          6
.equ K18_DMA_STATUS_OWNERSHIP,       7
.equ K18_DMA_STATUS_ALLOCATOR,       8
.equ K18_DMA_STATUS_OVERLAP,         9
.equ K18_DMA_STATUS_STATE,           10

.endif
