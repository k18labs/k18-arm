/* SPDX-License-Identifier: Apache-2.0 */
ENTRY(_start)
SECTIONS
{
  . = 0x40200000;
  .text : { *(.text.start) *(.text.net_service) *(.text.net_tcp_frame) *(.text.net_tcp) *(.text.net_tcp_conn) *(.text.net_ip) *(.text.net_l2) *(.text.model) *(.text*) }
  .rodata : { *(.rodata*) }
  .data : { *(.data*) }
  . = ALIGN(16);
  .bss (NOLOAD) : { *(.bss*) *(COMMON) }
}
