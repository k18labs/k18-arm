/* SPDX-License-Identifier: Apache-2.0 */
ENTRY(_start)
SECTIONS
{
  . = 0x40200000;
  .text : { *(.text.boot) *(.text*) }
  .rodata : { *(.rodata*) }
  .data : { *(.data*) }
  .bss (NOLOAD) : { *(.bss*) *(COMMON) }
  . = 0x41000000;
  .dma_pool (NOLOAD) :
  {
    test_dma_pool_start = .;
    . += 0x00100000;
    test_dma_pool_end = .;
  }
}
