// SPDX-License-Identifier: Apache-2.0
    .ifndef BOOT_INFO_SIZE

    // Version 1 boot_info. Addresses are physical, fields are little-endian.
    .equ BOOT_INFO_MAGIC, 0x31544f4f4238314b // K18BOOT1
    .equ BOOT_INFO_VERSION, 1
    .equ BOOT_INFO_SIZE, 128
    .equ BOOT_INFO_ALIGN, 8

    .equ MAGIC_OFFSET, 0
    .equ VERSION_OFFSET, 8
    .equ SIZE_OFFSET, 12
    .equ MEMORY_MAP_OFFSET, 16
    .equ MEMORY_MAP_BYTES_OFFSET, 24
    .equ DESCRIPTOR_BYTES_OFFSET, 32
    .equ DESCRIPTOR_VERSION_OFFSET, 40
    .equ FLAGS_OFFSET, 44
    .equ FDT_OFFSET, 48
    .equ FDT_BYTES_OFFSET, 56
    .equ KERNEL_BASE_OFFSET, 64
    .equ KERNEL_BYTES_OFFSET, 72
    .equ KERNEL_ENTRY_OFFSET, 80
    .equ KERNEL_STACK_BASE_OFFSET, 88
    .equ KERNEL_STACK_BYTES_OFFSET, 96
    .equ UART_BASE_OFFSET, 104
    .equ PLATFORM_ID_OFFSET, 112
    .equ INITIAL_EL_OFFSET, 116
    .equ EXCEPTION_STACK_BASE_OFFSET, 120

    .equ FDT_VALID, (1 << 0)
    .equ QEMU_VIRT_PL011, (1 << 1)
    .equ PLATFORM_QEMU_VIRT, 1
    .equ QEMU_VIRT_UART_BASE, 0x09000000
    .equ KERNEL_STACK_SIZE, 65536
    .equ EXCEPTION_STACK_SIZE, 4096

    // Terminal fault record. Each field is a little-endian 64-bit value.
    .equ FAULT_RECORD_MAGIC, 0x544c55414638314b // K18FAULT
    .equ FAULT_RECORD_SIZE, 104
    .equ FAULT_RECORD_ALIGN, 8

    .equ FAULT_MAGIC_OFFSET, 0
    .equ FAULT_VECTOR_OFFSET, 8
    .equ FAULT_ESR_OFFSET, 16
    .equ FAULT_ELR_OFFSET, 24
    .equ FAULT_FAR_OFFSET, 32
    .equ FAULT_SPSR_OFFSET, 40
    .equ FAULT_X0_OFFSET, 48
    .equ FAULT_X1_OFFSET, 56
    .equ FAULT_X9_OFFSET, 64
    .equ FAULT_X10_OFFSET, 72
    .equ FAULT_SP_OFFSET, 80
    .equ FAULT_X19_OFFSET, 88
    .equ FAULT_X20_OFFSET, 96

    .endif
