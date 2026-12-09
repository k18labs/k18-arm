// SPDX-License-Identifier: Apache-2.0
.section .text.boot,"ax"
.balign 4
.global _start
_start:
    msr daifset, #15
    ldr x9, =stack_top
    mov sp, x9
    ldr x0, =started
    bl write0
    ldr x0, =actual
    ldr x1, =minus_one
    ldr x2, =minus_two
    bl k18_x25519_fe_mul
    ldr x0, =done
    bl write0
    ldr x0, =actual
    ldr x1, =expected
    mov x2, #128
    bl cmpbytes
    cbnz x0, fail
    ldr x0, =actual
    ldr x1, =field_one
    ldr x2, =field_two
    bl k18_x25519_fe_sub
    ldr x0, =actual
    ldr x1, =field_p_minus_1
    mov x2, #128
    bl cmpbytes
    cbnz x0, fail
    ldr x0, =actual
    ldr x1, =field_p_minus_1
    ldr x2, =field_p_minus_2
    bl k18_x25519_fe_add
    ldr x0, =actual
    ldr x1, =field_p_minus_3
    mov x2, #128
    bl cmpbytes
    cbnz x0, fail
    // Independently exercise the fixed exponentiation path: 2 * inv(2) == 1.
    ldr x0, =inverse_two
    ldr x1, =field_two
    bl k18_x25519_fe_inv
    ldr x9, =inverse_two
    ldr x10, =actual
    mov x11, #16
.Linv_copy_check:
    ldr x12, [x9], #8
    str x12, [x10], #8
    subs x11, x11, #1
    b.ne .Linv_copy_check
    ldr x0, =actual
    ldr x1, =inverse_two_expected
    mov x2, #128
    bl cmpbytes
    cbnz x0, fail
    ldr x0, =actual
    ldr x1, =inverse_two
    ldr x2, =field_two
    bl k18_x25519_fe_mul
    ldr x0, =actual
    ldr x1, =one_expected
    mov x2, #128
    bl cmpbytes
    cbnz x0, fail
    ldr x0, =pass
    bl write0
    mov x0, #0x20
    ldr x1, =exit_ok
    hlt #0xf000
1:  wfe
    b 1b
cmpbytes:
    mov x3, xzr
2:  cmp x3, x2
    b.hs 4f
    ldrb w4, [x0, x3]
    ldrb w5, [x1, x3]
    cmp w4, w5
    b.ne 3f
    add x3, x3, #1
    b 2b
3:  mov x0, #1
    ret
4:  mov x0, xzr
    ret
fail:
    ldr x9, =actual
    ldr x14, =hexbuf
    mov x10, #64
5:  ldrb w11, [x9], #1
    lsr w12, w11, #4
    bl print_nibble
    strb w1, [x14], #1
    and w12, w11, #15
    bl print_nibble
    strb w1, [x14], #1
    subs x10, x10, #1
    b.ne 5b
    strb wzr, [x14]
    ldr x0, =hexbuf
    bl write0
    ldr x0, =bad
    mov x0, #0x20
    ldr x1, =exit_bad
    hlt #0xf000
write0:
    mov x1, x0
    mov x0, #4
    hlt #0xf000
    ret
print_nibble:
    ldr x13, =hex_chars
    ldrb w1, [x13, x12]
    ret
.section .rodata
pass: .asciz "FIELD_PASS\n"
bad: .asciz "FIELD_FAIL\n"
started: .asciz "FIELD_STARTED\n"
done: .asciz "FIELD_DONE\n"
hex_chars: .ascii "0123456789abcdef"
exit_ok: .xword 0x20026,0
exit_bad: .xword 0x20026,1
.section .data
hexbuf: .space 129
.balign 8
minus_one: .quad 65516,65535,65535,65535,65535,65535,65535,65535,65535,65535,65535,65535,65535,65535,65535,32767
minus_two: .quad 65515,65535,65535,65535,65535,65535,65535,65535,65535,65535,65535,65535,65535,65535,65535,32767
expected: .quad 2,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0
one_expected: .quad 1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0
field_two: .quad 2,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0
field_one: .quad 1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0
field_p_minus_1: .quad 65516,65535,65535,65535,65535,65535,65535,65535,65535,65535,65535,65535,65535,65535,65535,32767
field_p_minus_2: .quad 65515,65535,65535,65535,65535,65535,65535,65535,65535,65535,65535,65535,65535,65535,65535,32767
field_p_minus_3: .quad 65514,65535,65535,65535,65535,65535,65535,65535,65535,65535,65535,65535,65535,65535,65535,32767
inverse_two_expected: .quad 65527,65535,65535,65535,65535,65535,65535,65535,65535,65535,65535,65535,65535,65535,65535,16383
inverse_two: .space 128
actual: .space 128
.section .bss
.balign 16
stack: .space 32768
stack_top:
