/* SPDX-License-Identifier: Apache-2.0 */
ENTRY(_start)
SECTIONS
{
  . = 0x40200000;
  .text : { *(.text.boot) *(.text.tls13_record) *(.text*) }
  .rodata : { *(.rodata*) }
  .data : { *(.data*) }
  .bss : { *(.bss*) *(COMMON) }
}
