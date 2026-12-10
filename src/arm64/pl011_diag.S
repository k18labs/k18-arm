// SPDX-License-Identifier: Apache-2.0
// Modified by K18 ARM contributors in 2026.
    .text
    .balign 4
    .global k18_pl011_write
// x0 = PL011 base, x1 = bytes, x2 = length. Bound each byte's TXFF wait.
k18_pl011_write:
    cbz     x2, .Ldone
.Lbyte:
    mov     w3, #65536
.Lpoll:
    ldr     w4, [x0, #0x18]         // UARTFR
    tbz     w4, #5, .Lsend         // TXFF
    subs    w3, w3, #1
    b.ne    .Lpoll
    mov     x0, #1
    ret
.Lsend:
    ldrb    w4, [x1], #1
    str     w4, [x0]                // UARTDR
    subs    x2, x2, #1
    b.ne    .Lbyte
.Ldone:
    mov     x0, #0
    ret
