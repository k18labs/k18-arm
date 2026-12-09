// SPDX-License-Identifier: Apache-2.0
#include "tls13_transcript.inc"

.section .rodata,"a"
#include "transcript_vectors.inc"
small: .byte 1,0,0,0
wrong_len: .byte 1,1,0,0
full: .byte 11,0,255,252
      .space 65532
pass: .asciz "TLS13_TRANSCRIPT_MODEL_PASS\n"
status_fail: .asciz "TLS13_TRANSCRIPT_STATUS_FAIL\n"
bytes_fail: .asciz "TLS13_TRANSCRIPT_BYTES_FAIL\n"
.balign 8
success: .xword 0x20026,0
failure: .xword 0x20026,1

.macro init_args capacity
    adr     x0, state
    adr     x1, backing
    mov     x2, #\capacity
.endm
.macro args label, len
    adr     x0, state
    adr     x1, \label
    mov     x2, #\len
.endm
.macro expect op, status
    bl      k18_tls13_transcript_\op
    cmp     x0, #K18_TLS13_TRANSCRIPT_\status
    b.ne    fail_status
.endm
.macro reject op, status
    bl      snapshot
    expect  \op, \status
    adr     x9, arena
    adr     x10, saved
    ldr     x11, =arena_bytes
    bl      equal
.endm
.macro init capacity
    init_args \capacity
    expect  init, OK
.endm
.macro append name
    args    \name, \name\()_size
    expect  append, OK
.endm
.macro check_hash expected
    args    output, 32
    expect  hash, OK
    adr     x9, output
    adr     x10, \expected
    mov     x11, #32
    bl      equal
.endm

.section .text.boot,"ax"
.global _start
_start:
    msr     daifset, #15
    ldr     x9, =stack_top
    mov     sp, x9

    init    286
    check_hash empty_hash
    append  client
    append  server
    check_hash traffic_hash
    adr     x0, state
    reject  hrr, STATE              // two messages are already present

    init    286
    append  client
    adr     x0, state
    expect  hrr, OK
    adr     x9, backing
    adr     x10, synthetic
    mov     x11, #36
    bl      equal
    adr     x0, state
    reject  hrr, STATE              // a second transform must fail
    append  retry
    check_hash retry_hash

    init    K18_TLS13_TRANSCRIPT_MAX
    args    full, K18_TLS13_TRANSCRIPT_MAX
    expect  append, OK
    check_hash full_hash
    args    small, 4
    reject  append, LIMIT
    adr     x9, backing
    mov     x10, #65536
    ldrb    w10, [x9, x10]
    cmp     w10, #0x5a
    b.ne    fail_bytes

    init    35
    adr     x0, state
    reject  hrr, STATE
    args    small, 4
    expect  append, OK
    adr     x0, state
    reject  hrr, LIMIT
    init    36
    args    small, 4
    expect  append, OK
    adr     x0, state
    expect  hrr, OK                 // exact room for a synthetic message

    init    512
    append  client
    // The SHA fault injection writes into its output before returning error.
    adr     x19, inject
    mov     w10, #1
    strb    w10, [x19]
    args    output, 32
    reject  hash, CRYPTO
    bl      check_digest_wiped
    adr     x0, state
    reject  hrr, CRYPTO
    bl      check_digest_wiped
    strb    wzr, [x19]

    init_args 0
    reject  init, LIMIT
    init_args 65536
    add     x2, x2, #1
    reject  init, LIMIT
    init_args 32
    mov     x0, #-32
    reject  init, ARGUMENT
    init_args 32
    mov     x1, #-32
    reject  init, ARGUMENT
    init_args 32
    add     x1, x0, #31
    reject  init, OVERLAP
    init_args 32
    sub     x1, x0, #31
    reject  init, OVERLAP
    init_args 512
    mov     x0, xzr
    reject  init, ARGUMENT
    init_args 512
    mov     x1, xzr
    reject  init, ARGUMENT
    init_args 512
    add     x0, x0, #1
    reject  init, ARGUMENT

    args    wrong_len, 4
    reject  append, LENGTH          // high uint24 byte must count
    args    client, 3
    reject  append, LENGTH
    args    client, client_size+1
    reject  append, LENGTH
    args    client, client_size-1
    reject  append, LENGTH
    args    output, 31
    reject  hash, LENGTH

    .macro bad_ranges op, n
    args    output, \n
    mov     x1, xzr
    reject  \op, ARGUMENT
    args    output, \n
    mov     x1, #-1
    reject  \op, ARGUMENT
    args    state+31, \n
    reject  \op, OVERLAP
    args    state, \n
    sub     x1, x1, #(\n-1)
    reject  \op, OVERLAP
    args    backing+511, \n
    reject  \op, OVERLAP
    args    backing, \n
    sub     x1, x1, #(\n-1)
    reject  \op, OVERLAP
    .endm
    bad_ranges append, 4
    bad_ranges hash, 32
    args    output, 32
    sub     x1, sp, #(K18_TLS13_TRANSCRIPT_STACK+31)
    reject  hash, OVERLAP

    // Each corruption test restores the field before the next operation.
    .macro corrupt offset, value, status
    args    output, 32
    ldr     x20, [x0, #\offset]
    mov     x21, #\value
    str     x21, [x0, #\offset]
    reject  hash, \status
    adr     x0, state
    str     x20, [x0, #\offset]
    .endm
    corrupt K18_TLS13_TRANSCRIPT_MAGIC, 0, STATE
    args    output, 32
    str     wzr, [x0, #K18_TLS13_TRANSCRIPT_VERSION]
    reject  hash, STATE
    init    512
    corrupt K18_TLS13_TRANSCRIPT_BUFFER, 0, ARGUMENT
    corrupt K18_TLS13_TRANSCRIPT_BUFFER, -8, ARGUMENT
    corrupt K18_TLS13_TRANSCRIPT_CAPACITY, 0, LIMIT
    corrupt K18_TLS13_TRANSCRIPT_CAPACITY, -1, LIMIT
    corrupt K18_TLS13_TRANSCRIPT_USED, 513, STATE
    corrupt K18_TLS13_TRANSCRIPT_USED, 3, STATE
    args    output, 32
    add     x21, x0, #31
    str     x21, [x0, #K18_TLS13_TRANSCRIPT_BUFFER]
    reject  hash, OVERLAP
    init    512
    args    output, 32
    sub     x21, sp, #1
    str     x21, [x0, #K18_TLS13_TRANSCRIPT_BUFFER]
    reject  hash, OVERLAP

    adr     x1, pass
    mov     x0, #4
    hlt     #0xf000
    adr     x1, success
    b       exit_model
fail_bytes:
    adr     x1, bytes_fail
    b       fail
fail_status:
    adr     x1, status_fail
fail:
    mov     x0, #4
    hlt     #0xf000
    adr     x1, failure
exit_model:
    mov     x0, #0x20
    hlt     #0xf000

// Snapshot the full caller arena while retaining call arguments in x0..x2.
snapshot:
    adr     x9, arena
    adr     x10, saved
    ldr     x11, =arena_bytes
1:  ldrb    w12, [x9], #1
    strb    w12, [x10], #1
    subs    x11, x11, #1
    b.ne    1b
    ret
equal:
1:  ldrb    w12, [x9], #1
    ldrb    w13, [x10], #1
    cmp     w12, w13
    b.ne    fail_bytes
    subs    x11, x11, #1
    b.ne    1b
    ret
check_digest_wiped:
    sub     x9, sp, #32
    mov     x10, #32
1:  ldrb    w11, [x9], #1
    cbnz    w11, fail_bytes
    subs    x10, x10, #1
    b.ne    1b
    ret

.global __wrap_arm_sha256_digest
__wrap_arm_sha256_digest:
    adr     x9, inject
    ldrb    w9, [x9]
    cbz     w9, __real_arm_sha256_digest
    mov     x9, #-1
    stp     x9, x9, [x0]
    stp     x9, x9, [x0, #16]
    mov     w0, #1
    ret

.section .data,"aw"
.balign 8
arena:   .space 32,0x5a
state:   .space K18_TLS13_TRANSCRIPT_BYTES
         .space 33,0x5a
backing: .space K18_TLS13_TRANSCRIPT_MAX,0xa5
         .space 32,0x5a
output:  .space 32,0xc3
         .space 32,0x5a
.equ arena_bytes, .-arena
inject:  .byte 0
.section .bss,"aw",%nobits
saved:   .space arena_bytes
.section .note.GNU-stack,"",%progbits
