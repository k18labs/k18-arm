/* SPDX-License-Identifier: Apache-2.0 */
ENTRY(_start)
PHDRS { text PT_LOAD FLAGS(5); ro PT_LOAD FLAGS(4); data PT_LOAD FLAGS(6); }
SECTIONS {
  . = 0x40200000;
  .text : { *(.text.boot) *(.text*) } :text
  .rodata : { *(.rodata*) } :ro
  . = ALIGN(0x1000);
  .data : { *(.data*) } :data
  .bss : { *(.bss*) *(COMMON) } :data
  . = ALIGN(16);
  . += 0x4000;
  stack_top = .;
  /DISCARD/ : { *(.comment) *(.note*) *(.eh_frame*) }
}
