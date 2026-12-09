/* SPDX-License-Identifier: Apache-2.0 */
ENTRY(_start)
SECTIONS {
    . = 0x40200000;
    .text : { *(.text.boot) *(.text*) }
    .rodata : { *(.rodata*) }
    .data : { *(.data*) }
    .bss (NOLOAD) : { *(.bss*) *(COMMON) }
}
