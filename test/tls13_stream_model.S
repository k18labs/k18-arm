// SPDX-License-Identifier: Apache-2.0
#include "tls13_stream_abi.inc"

.section .text.boot,"ax"
.balign 4
.global _start
_start:
    msr     daifset, #15
    adrp    x9, test_stack_top
    add     x9, x9, :lo12:test_stack_top
    mov     sp, x9

    adr     x0, state
    bl      k18_tls13_stream_init
    cbnz    x0, fail_init
    // A zero-byte read is valid and leaves the incomplete framer unchanged.
    adr     x0, state
    mov     x1, xzr
    mov     x2, xzr
    adr     x3, result
    bl      k18_tls13_stream_feed
    cbnz    x0, fail_empty
    ldr     w9, [x3, #K18_TLS13_STREAM_RESULT_CONSUMED]
    cbnz    w9, fail_empty

    // Split first record: partial header, then header+one payload byte, then rest.
    adr     x0, state
    adr     x1, record_a
    mov     x2, #2
    adr     x3, result
    bl      k18_tls13_stream_feed
    cbnz    x0, fail_partial_a
    ldr     w9, [x3, #K18_TLS13_STREAM_RESULT_CONSUMED]
    cmp     w9, #2
    b.ne    fail_partial_a
    adr     x9, state
    ldr     x10, [x9, #K18_TLS13_STREAM_USED]
    cmp     x10, #2
    b.ne    fail_partial_a

    adr     x0, state
    adr     x1, record_a+2
    mov     x2, #4
    adr     x3, result
    bl      k18_tls13_stream_feed
    cbnz    x0, fail_partial_b
    ldr     w9, [x3, #K18_TLS13_STREAM_RESULT_CONSUMED]
    cmp     w9, #4
    b.ne    fail_partial_b
    adr     x9, state
    ldr     x10, [x9, #K18_TLS13_STREAM_USED]
    cmp     x10, #6
    b.ne    fail_partial_b
    ldr     x10, [x9, #K18_TLS13_STREAM_NEED]
    cmp     x10, #8
    b.ne    fail_partial_b

    adr     x0, state
    adr     x1, record_a+6
    mov     x2, #2
    adr     x3, result
    bl      k18_tls13_stream_feed
    cmp     x0, #K18_TLS13_STREAM_READY
    b.ne    fail_ready_a
    ldr     w9, [x3, #K18_TLS13_STREAM_RESULT_CONSUMED]
    cmp     w9, #2
    b.ne    fail_ready_a
    ldr     w9, [x3, #K18_TLS13_STREAM_RESULT_LENGTH]
    cmp     w9, #8
    b.ne    fail_ready_a
    ldr     x10, [x3, #K18_TLS13_STREAM_RESULT_RECORD]
    adr     x11, state+K18_TLS13_STREAM_BUFFER
    cmp     x10, x11
    b.ne    fail_ready_a
    adr     x12, record_a
    mov     x13, #8
.Lcompare_a:
    cbz     x13, .Lrecord_a_equal
    ldrb    w14, [x10], #1
    ldrb    w15, [x12], #1
    cmp     w14, w15
    b.ne    fail_record_a_bytes
    sub     x13, x13, #1
    b       .Lcompare_a
.Lrecord_a_equal:
    // A completed borrowed record cannot be overwritten until release.
    adr     x0, state
    adr     x1, record_b
    mov     x2, #5
    adr     x3, result
    bl      k18_tls13_stream_feed
    cmp     x0, #K18_TLS13_STREAM_ERR_BUSY
    b.ne    fail_busy
    adr     x0, state
    bl      k18_tls13_stream_release
    cbnz    x0, fail_release_a
    adr     x9, state
    ldp     x10, x11, [x9, #K18_TLS13_STREAM_USED]
    orr     x10, x10, x11
    cbnz    x10, fail_release_a
    ldr     x9, [x9, #K18_TLS13_STREAM_BUFFER]
    cbnz    x9, fail_release_a

    // One TCP chunk may contain several records. Feed stops at the first;
    // exact consumption lets the caller submit the untouched suffix later.
    adr     x0, state
    bl      k18_tls13_stream_init
    cbnz    x0, fail_init
    adr     x0, state
    adr     x1, records_ab
    mov     x2, #11
    adr     x3, result
    bl      k18_tls13_stream_feed
    cmp     x0, #K18_TLS13_STREAM_READY
    b.ne    fail_record_one
    ldr     w9, [x3, #K18_TLS13_STREAM_RESULT_CONSUMED]
    cmp     w9, #5
    b.ne    fail_record_one
    ldr     w9, [x3, #K18_TLS13_STREAM_RESULT_LENGTH]
    cmp     w9, #5
    b.ne    fail_record_one
    adr     x0, state
    bl      k18_tls13_stream_release
    cbnz    x0, fail_record_one
    adr     x0, state
    adr     x1, records_ab+5
    mov     x2, #6
    adr     x3, result
    bl      k18_tls13_stream_feed
    cmp     x0, #K18_TLS13_STREAM_READY
    b.ne    fail_record_two
    ldr     w9, [x3, #K18_TLS13_STREAM_RESULT_CONSUMED]
    cmp     w9, #6
    b.ne    fail_record_two
    ldr     w9, [x3, #K18_TLS13_STREAM_RESULT_LENGTH]
    cmp     w9, #6
    b.ne    fail_record_two
    adr     x10, state+K18_TLS13_STREAM_BUFFER
    ldrb    w11, [x10]
    cmp     w11, #21
    b.ne    fail_record_two
    adr     x0, state
    bl      k18_tls13_stream_release
    cbnz    x0, fail_record_two

    // All ciphertext lengths through the generic TLS bound are accepted.
    adr     x0, state
    bl      k18_tls13_stream_init
    adr     x0, state
    adr     x1, max_header
    mov     x2, #5
    adr     x3, result
    bl      k18_tls13_stream_feed
    cbnz    x0, fail_max_header
    ldr     x9, =K18_TLS13_STREAM_MAX_WIRE
    adr     x10, state
    ldr     x11, [x10, #K18_TLS13_STREAM_NEED]
    cmp     x11, x9
    b.ne    fail_max_header
    adr     x0, state
    bl      k18_tls13_stream_release
    cmp     x0, #K18_TLS13_STREAM_ERR_STATE
    b.ne    fail_max_header

    // A full maximum-size record is copied and wiped across the whole buffer.
    adr     x0, state
    bl      k18_tls13_stream_init
    adr     x0, state
    adr     x1, max_record
    mov     x2, #K18_TLS13_STREAM_MAX_WIRE
    adr     x3, result
    bl      k18_tls13_stream_feed
    cmp     x0, #K18_TLS13_STREAM_READY
    b.ne    fail_max_record
    ldr     w9, [x3, #K18_TLS13_STREAM_RESULT_CONSUMED]
    mov     w10, #K18_TLS13_STREAM_MAX_WIRE
    cmp     w9, w10
    b.ne    fail_max_record
    ldr     w9, [x3, #K18_TLS13_STREAM_RESULT_LENGTH]
    cmp     w9, w10
    b.ne    fail_max_record
    adr     x10, state+K18_TLS13_STREAM_BUFFER+K18_TLS13_STREAM_MAX_WIRE-1
    ldrb    w11, [x10]
    cmp     w11, #0xa5
    b.ne    fail_max_record
    adr     x0, state
    bl      k18_tls13_stream_release
    cbnz    x0, fail_max_record
    adr     x10, state+K18_TLS13_STREAM_BUFFER+K18_TLS13_STREAM_MAX_WIRE-1
    ldrb    w11, [x10]
    cbnz    w11, fail_max_record

    // USED greater than NEED is corrupt state, not an outstanding borrow.
    adr     x0, state
    bl      k18_tls13_stream_init
    adr     x9, state
    mov     x10, #6
    mov     x11, #5
    stp     x10, x11, [x9, #K18_TLS13_STREAM_USED]
    adr     x0, state
    adr     x1, record_b
    mov     x2, #1
    adr     x3, result
    bl      k18_tls13_stream_feed
    cmp     x0, #K18_TLS13_STREAM_ERR_STATE
    b.ne    fail_corrupt_state

    // Corrupted caller state cannot turn release into an unbounded wipe.
    adr     x0, state
    bl      k18_tls13_stream_init
    adr     x9, state
    mov     x10, #-1
    stp     x10, x10, [x9, #K18_TLS13_STREAM_USED]
    adr     x0, state
    bl      k18_tls13_stream_release
    cmp     x0, #K18_TLS13_STREAM_ERR_STATE
    b.ne    fail_max_header

    // Malformed content type, version, and excessive length fail closed.
    adr     x0, state
    bl      k18_tls13_stream_init
    adr     x0, state
    adr     x1, bad_type
    mov     x2, #5
    adr     x3, result
    bl      k18_tls13_stream_feed
    cmp     x0, #K18_TLS13_STREAM_ERR_FORMAT
    b.ne    fail_bad_type
    adr     x9, state
    ldp     x10, x11, [x9, #K18_TLS13_STREAM_USED]
    orr     x10, x10, x11
    cbnz    x10, fail_bad_type
    ldr     x10, [x9, #K18_TLS13_STREAM_BUFFER]
    cbnz    x10, fail_bad_type

    adr     x0, state
    bl      k18_tls13_stream_init
    adr     x0, state
    adr     x1, bad_version
    mov     x2, #5
    adr     x3, result
    bl      k18_tls13_stream_feed
    cmp     x0, #K18_TLS13_STREAM_READY
    b.ne    fail_bad_version
    ldr     w9, [x3, #K18_TLS13_STREAM_RESULT_LENGTH]
    cmp     w9, #K18_TLS13_STREAM_HEADER_BYTES
    b.ne    fail_bad_version
    adr     x0, state
    bl      k18_tls13_stream_release
    cbnz    x0, fail_bad_version

    adr     x0, state
    bl      k18_tls13_stream_init
    adr     x0, state
    adr     x1, bad_length
    mov     x2, #5
    adr     x3, result
    bl      k18_tls13_stream_feed
    cmp     x0, #K18_TLS13_STREAM_ERR_LIMIT
    b.ne    fail_bad_length

    // State/input and input/result aliasing are rejected before writes.
    adr     x0, state
    bl      k18_tls13_stream_init
    adr     x0, state
    add     x1, x0, #K18_TLS13_STREAM_BUFFER
    mov     x2, #1
    adr     x3, result
    bl      k18_tls13_stream_feed
    cmp     x0, #K18_TLS13_STREAM_ERR_OVERLAP
    b.ne    fail_alias
    adr     x0, state
    adr     x1, record_a
    mov     x2, #1
    adr     x3, record_a
    bl      k18_tls13_stream_feed
    cmp     x0, #K18_TLS13_STREAM_ERR_OVERLAP
    b.ne    fail_alias

    mov     x0, #4
    adr     x1, pass
    hlt     #0xf000
    adr     x1, good
    b       semiexit
fail_init:         adr x1, fail_init_msg; b semiexit
fail_empty:        adr x1, fail_empty_msg; b semiexit
fail_partial_a:    adr x1, fail_partial_a_msg; b semiexit
fail_partial_b:    adr x1, fail_partial_b_msg; b semiexit
fail_ready_a:      adr x1, fail_ready_a_msg; b semiexit
fail_record_a_bytes: adr x1, fail_record_a_bytes_msg; b semiexit
fail_busy:         adr x1, fail_busy_msg; b semiexit
fail_release_a:    adr x1, fail_release_a_msg; b semiexit
fail_record_one:   adr x1, fail_record_one_msg; b semiexit
fail_record_two:   adr x1, fail_record_two_msg; b semiexit
fail_max_header:   adr x1, fail_max_header_msg; b semiexit
fail_max_record:   adr x1, fail_max_record_msg; b semiexit
fail_corrupt_state: adr x1, fail_corrupt_state_msg; b semiexit
fail_bad_type:     adr x1, fail_bad_type_msg; b semiexit
fail_bad_version:  adr x1, fail_bad_version_msg; b semiexit
fail_bad_length:   adr x1, fail_bad_length_msg; b semiexit
fail_alias:        adr x1, fail_alias_msg; b semiexit

semiexit:
    mov     x0, #4
    hlt     #0xf000
    mov     x0, #0x20
    hlt     #0xf000
    b       .

.section .rodata,"a"
.balign 8
record_a: .byte 22,3,1,0,3,0x11,0x22,0x33
record_b: .byte 21,3,3,0,1,0x00
records_ab: .byte 22,3,1,0,0,21,3,3,0,1,0
max_header: .byte 23,3,3,0x41,0x00
bad_type: .byte 19,3,3,0,0
bad_version: .byte 22,1,0,0,0
bad_length: .byte 23,3,3,0x41,0x01
max_record:
    .byte 23,1,0,0x41,0x00
    .rept K18_TLS13_STREAM_MAX_CIPHERTEXT
    .byte 0xa5
    .endr
pass: .asciz "TLS13_STREAM_MODEL_PASS"
good: .xword 0x20026,0
fail_init_msg: .asciz "TLS13_STREAM_FAIL_INIT"
fail_empty_msg: .asciz "TLS13_STREAM_FAIL_EMPTY"
fail_partial_a_msg: .asciz "TLS13_STREAM_FAIL_PARTIAL_A"
fail_partial_b_msg: .asciz "TLS13_STREAM_FAIL_PARTIAL_B"
fail_ready_a_msg: .asciz "TLS13_STREAM_FAIL_READY_A"
fail_record_a_bytes_msg: .asciz "TLS13_STREAM_FAIL_RECORD_A_BYTES"
fail_busy_msg: .asciz "TLS13_STREAM_FAIL_BUSY"
fail_release_a_msg: .asciz "TLS13_STREAM_FAIL_RELEASE_A"
fail_record_one_msg: .asciz "TLS13_STREAM_FAIL_RECORD_ONE"
fail_record_two_msg: .asciz "TLS13_STREAM_FAIL_RECORD_TWO"
fail_max_header_msg: .asciz "TLS13_STREAM_FAIL_MAX_HEADER"
fail_max_record_msg: .asciz "TLS13_STREAM_FAIL_MAX_RECORD"
fail_corrupt_state_msg: .asciz "TLS13_STREAM_FAIL_CORRUPT_STATE"
fail_bad_type_msg: .asciz "TLS13_STREAM_FAIL_BAD_TYPE"
fail_bad_version_msg: .asciz "TLS13_STREAM_FAIL_BAD_VERSION"
fail_bad_length_msg: .asciz "TLS13_STREAM_FAIL_BAD_LENGTH"
fail_alias_msg: .asciz "TLS13_STREAM_FAIL_ALIAS"

.section .bss,"aw",%nobits
.balign 8
state: .zero K18_TLS13_STREAM_STATE_BYTES
.balign 8
result: .zero K18_TLS13_STREAM_RESULT_BYTES
.balign 16
test_stack: .zero 4096
test_stack_top:
