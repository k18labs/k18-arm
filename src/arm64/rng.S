#include "rng_abi.inc"

// Source-only model links omit AES; DRBG entry points are unused there.
.weak arm_aes128_encrypt_block

.section .text
.balign 4
.global k18_rng_source_init
.type k18_rng_source_init, %function
// Check FEAT_RNG before entering the collector; no instruction fallback exists.
k18_rng_source_init:
    stp     x19, x20, [sp, #-16]!
    stp     x21, x30, [sp, #-16]!
    adrp    x19, k18_rng_seed
    add     x19, x19, :lo12:k18_rng_seed
#ifdef K18_RNG_TEST
    bl      k18_rng_test_feature
    mov     x20, x0
#else
    mrs     x20, ID_AA64ISAR0_EL1
    lsr     x20, x20, #60
    and     x20, x20, #0xf
#endif
    cmp     x20, #1
    b.ne    .Lunsupported
    mov     x0, x19
    bl      k18_rng_collect_seed
    b       .Lsource_init_done
.Lunsupported:
    mov     x0, x19
    bl      .Lwipe_seed
    mov     x0, #K18_RNG_UNSUPPORTED
.Lsource_init_done:
    ldp     x21, x30, [sp], #16
    ldp     x19, x20, [sp], #16
    ret
.size k18_rng_source_init, .-k18_rng_source_init

.global k18_rng_collect_seed
.type k18_rng_collect_seed, %function
// Private helper: x0 points to a 32-byte writable seed buffer.
k18_rng_collect_seed:
    cbz     x0, .Largument
    stp     x19, x30, [sp, #-16]!
    stp     x20, x21, [sp, #-16]!
    stp     x22, x23, [sp, #-16]!
    mov     x19, x0
    mov     x20, #0              // byte offset
    adrp    x21, k18_rng_state
    add     x21, x21, :lo12:k18_rng_state
    ldr     w23, [x21, #K18_RNG_SOURCE_HEALTH]
.Lword:
    mov     x22, #8              // bounded attempts for this word
.Lretry:
#ifdef K18_RNG_TEST
    bl      k18_rng_test_read
#else
    mrs     x0, S3_3_C2_C4_1     // RNDRRS
    cset    x1, ne               // RNDRRS success is NZCV=0000; timeout is 0100.
#endif
    cbz     x1, .Linvalid
    ldr     x22, [x21, #K18_RNG_PREVIOUS_RAW]
    ldr     w23, [x21, #K18_RNG_SOURCE_HEALTH]
    cbz     w23, .Lstore_word
    cmp     x0, x22
    b.eq    .Lhealth
.Lstore_word:
    str     x0, [x19, x20]
    str     x0, [x21, #K18_RNG_PREVIOUS_RAW]
    mov     w23, #1
    str     w23, [x21, #K18_RNG_SOURCE_HEALTH]
    add     x20, x20, #8
    cmp     x20, #32
    b.lo    .Lword
    mov     x0, #K18_RNG_OK
    b       .Lcollect_done
.Linvalid:
    subs    x22, x22, #1
    b.ne    .Lretry
    mov     x0, #K18_RNG_SOURCE
    b       .Lcollect_fail
.Lhealth:
    mov     x0, #K18_RNG_HEALTH
.Lcollect_fail:
    mov     x23, x0
    mov     x0, x19
    bl      .Lwipe_seed
    mov     x0, x23
.Lcollect_done:
    ldp     x22, x23, [sp], #16
    ldp     x20, x21, [sp], #16
    ldp     x19, x30, [sp], #16
    ret
.Largument:
    mov     x0, #K18_RNG_ARGUMENT
    ret
.size k18_rng_collect_seed, .-k18_rng_collect_seed

// Instantiate AES-128 CTR_DRBG without a derivation function from the exact
// 32-byte seed produced by k18_rng_source_init.
.global k18_rng_init
.type k18_rng_init, %function
k18_rng_init:
    stp     x19, x20, [sp, #-16]!
    stp     x21, x30, [sp, #-16]!
    stp     x22, x23, [sp, #-16]!
    adrp    x19, k18_rng_state
    add     x19, x19, :lo12:k18_rng_state
    // Keep the continuous source health state across re-instantiation.
    ldr     x22, [x19, #K18_RNG_PREVIOUS_RAW]
    ldr     w23, [x19, #K18_RNG_SOURCE_HEALTH]
    mov     x0, x19
    bl      .Lwipe_state
    str     x22, [x19, #K18_RNG_PREVIOUS_RAW]
    str     w23, [x19, #K18_RNG_SOURCE_HEALTH]
    // A source-only harness leaves the weak AES dependency unresolved. If
    // somebody invokes the DRBG there, fail closed rather than branching to 0.
    adrp    x9, arm_aes128_encrypt_block
    add     x9, x9, :lo12:arm_aes128_encrypt_block
    cbz     x9, .Linit_no_aes
    bl      k18_rng_source_init
    cbnz    x0, .Linit_fail
    adrp    x0, k18_rng_seed
    add     x0, x0, :lo12:k18_rng_seed
    bl      .Lupdate
    cbnz    x0, .Linit_fail
    adrp    x0, k18_rng_seed
    add     x0, x0, :lo12:k18_rng_seed
    bl      .Lwipe_seed
    mov     w9, #1
    str     w9, [x19, #K18_RNG_INITIALIZED]
    mov     w9, #1
    str     w9, [x19, #K18_RNG_RESEED_COUNTER]
    mov     x0, #K18_RNG_OK
    b       .Linit_done
.Linit_no_aes:
    mov     x0, #K18_RNG_SOURCE
    b       .Linit_fail
.Linit_fail:
    mov     x20, x0
    mov     x0, x19
    bl      .Lwipe_state_keep_health
    adrp    x0, k18_rng_seed
    add     x0, x0, :lo12:k18_rng_seed
    bl      .Lwipe_seed
    mov     x0, x20
.Linit_done:
    ldp     x22, x23, [sp], #16
    ldp     x21, x30, [sp], #16
    ldp     x19, x20, [sp], #16
    ret
.size k18_rng_init, .-k18_rng_init

// Reseed using fresh source material, update (Key,V), reset reseed_counter.
.global k18_rng_reseed
.type k18_rng_reseed, %function
k18_rng_reseed:
    stp     x19, x20, [sp, #-16]!
    stp     x21, x30, [sp, #-16]!
    adrp    x19, k18_rng_state
    add     x19, x19, :lo12:k18_rng_state
    ldr     w9, [x19, #K18_RNG_INITIALIZED]
    cbz     w9, .Lreseed_state
    bl      k18_rng_source_init
    cbnz    x0, .Lreseed_fail
    adrp    x0, k18_rng_seed
    add     x0, x0, :lo12:k18_rng_seed
    bl      .Lupdate
    cbnz    x0, .Lreseed_fail
    adrp    x0, k18_rng_seed
    add     x0, x0, :lo12:k18_rng_seed
    bl      .Lwipe_seed
    mov     w9, #1
    str     w9, [x19, #K18_RNG_RESEED_COUNTER]
    mov     x0, #K18_RNG_OK
    b       .Lreseed_done
.Lreseed_state:
    mov     x0, #K18_RNG_STATE
    b       .Lreseed_done
.Lreseed_fail:
    mov     x20, x0
    mov     x0, x19
    bl      .Lwipe_state_keep_health
    adrp    x0, k18_rng_seed
    add     x0, x0, :lo12:k18_rng_seed
    bl      .Lwipe_seed
    mov     x0, x20
.Lreseed_done:
    ldp     x21, x30, [sp], #16
    ldp     x19, x20, [sp], #16
    ret
.size k18_rng_reseed, .-k18_rng_reseed

// Generate output with CTR_DRBG's increment/encrypt loop and post-generate
// Update. A request is rejected before writing if pointer/length is invalid.
.global k18_random_bytes
.type k18_random_bytes, %function
k18_random_bytes:
    cbz     x0, .Lrandom_argument
    cmp     x1, #1
    b.lo    .Lrandom_length
    cmp     x1, #K18_RNG_MAX_REQUEST
    b.hi    .Lrandom_length
    adds    x9, x0, x1
    b.cs    .Lrandom_argument
    // The destination must not alias private entropy or DRBG state.
    adrp    x10, k18_rng_state
    add     x10, x10, :lo12:k18_rng_state
    add     x11, x10, #K18_RNG_STATE_BYTES
    cmp     x0, x11
    b.hs    .Lcheck_seed_overlap
    cmp     x10, x9
    b.lo    .Lrandom_argument
.Lcheck_seed_overlap:
    adrp    x10, k18_rng_seed
    add     x10, x10, :lo12:k18_rng_seed
    add     x11, x10, #32
    cmp     x0, x11
    b.hs    .Lrandom_span_valid
    cmp     x10, x9
    b.lo    .Lrandom_argument
.Lrandom_span_valid:
    stp     x19, x30, [sp, #-16]!
    stp     x20, x21, [sp, #-16]!
    stp     x22, x23, [sp, #-16]!
    sub     sp, sp, #16
    mov     x19, x0
    mov     x20, x1
    adrp    x21, k18_rng_state
    add     x21, x21, :lo12:k18_rng_state
    ldr     w9, [x21, #K18_RNG_INITIALIZED]
    cbz     w9, .Lrandom_state
    ldr     w9, [x21, #K18_RNG_RESEED_COUNTER]
    cmp     w9, #K18_RNG_RESEED_LIMIT
    b.ls    .Lrandom_generate
    bl      k18_rng_reseed
    cbnz    x0, .Lrandom_failed
.Lrandom_generate:
    mov     x22, x19
    mov     x23, x20
.Lgenerate_block:
    add     x0, x21, #K18_RNG_V
    bl      .Lincrement_v
    add     x0, x21, #K18_RNG_KEY
    add     x1, x21, #K18_RNG_V
    add     x2, sp, #0
    bl      arm_aes128_encrypt_block
    cbnz    x0, .Lrandom_failed
    mov     x9, #16
    cmp     x23, #16
    csel    x9, x23, x9, lo
    mov     x10, #0
.Lcopy_generated:
    ldrb    w11, [sp, x10]
    strb    w11, [x22, x10]
    add     x10, x10, #1
    cmp     x10, x9
    b.lo    .Lcopy_generated
    add     x22, x22, x9
    sub     x23, x23, x9
    cbnz    x23, .Lgenerate_block
    mov     x0, xzr
    bl      .Lupdate
    cbnz    x0, .Lrandom_failed
    ldr     w9, [x21, #K18_RNG_RESEED_COUNTER]
    add     w9, w9, #1
    str     w9, [x21, #K18_RNG_RESEED_COUNTER]
    mov     x0, #K18_RNG_OK
    b       .Lrandom_done
.Lrandom_state:
    mov     x0, #K18_RNG_STATE
    b       .Lrandom_done
.Lrandom_failed:
    mov     x22, x0
    mov     x0, x21
    bl      .Lwipe_state_keep_health
    adrp    x0, k18_rng_seed
    add     x0, x0, :lo12:k18_rng_seed
    bl      .Lwipe_seed
    mov     x9, x20
    mov     x10, x19
.Lrandom_wipe_output:
    cbz     x9, .Lrandom_wipe_done
    strb    wzr, [x10], #1
    subs    x9, x9, #1
    b.ne    .Lrandom_wipe_output
.Lrandom_wipe_done:
    mov     x0, x22
.Lrandom_done:
    // The 16-byte AES output staging block is secret on both success and error.
    stp     xzr, xzr, [sp]
    add     sp, sp, #16
    ldp     x22, x23, [sp], #16
    ldp     x20, x21, [sp], #16
    ldp     x19, x30, [sp], #16
    ret
.Lrandom_argument:
    mov     x0, #K18_RNG_ARGUMENT
    ret
.Lrandom_length:
    mov     x0, #K18_RNG_LENGTH
    ret
.size k18_random_bytes, .-k18_random_bytes

// CTR_DRBG_Update(seed32): temp = AES_K(inc(V)) || AES_K(inc(V));
// Key,V = temp XOR provided_data. x0 is null for the all-zero post-gen data.
.Lupdate:
    stp     x19, x20, [sp, #-16]!
    stp     x21, x30, [sp, #-16]!
    sub     sp, sp, #32
    mov     x19, x0
    adrp    x20, k18_rng_state
    add     x20, x20, :lo12:k18_rng_state
    mov     x21, #0
.Lupdate_loop:
    add     x0, x20, #K18_RNG_V
    bl      .Lincrement_v
    add     x0, x20, #K18_RNG_KEY
    add     x1, x20, #K18_RNG_V
    add     x2, sp, x21
    bl      arm_aes128_encrypt_block
    cbnz    x0, .Lupdate_fail
    add     x21, x21, #16
    cmp     x21, #32
    b.lo    .Lupdate_loop
    mov     x21, #0
.Lupdate_xor:
    ldrb    w9, [sp, x21]
    cbz     x19, .Lupdate_zero
    ldrb    w10, [x19, x21]
    eor     w9, w9, w10
    b       .Lupdate_store
.Lupdate_zero:
    // Null provided_data is interpreted as a zero 32-byte string.
.Lupdate_store:
    strb    w9, [x20, x21]
    add     x21, x21, #1
    cmp     x21, #16
    b.lo    .Lupdate_xor
    mov     x21, #0
.Lupdate_v_xor:
    add     x11, sp, #16
    ldrb    w9, [x11, x21]
    cbz     x19, .Lupdate_v_zero
    add     x11, x19, #16
    ldrb    w10, [x11, x21]
    eor     w9, w9, w10
.Lupdate_v_zero:
    add     x11, x20, #16
    strb    w9, [x11, x21]
    add     x21, x21, #1
    cmp     x21, #16
    b.lo    .Lupdate_v_xor
    mov     x0, #K18_RNG_OK
    b       .Lupdate_done
.Lupdate_fail:
    mov     x0, #K18_RNG_SOURCE
.Lupdate_done:
    stp     xzr, xzr, [sp]
    stp     xzr, xzr, [sp, #16]
    add     sp, sp, #32
    ldp     x21, x30, [sp], #16
    ldp     x19, x20, [sp], #16
    ret

// Increment a 128-bit big-endian V in place.
.Lincrement_v:
    mov     x9, #15
.Linc_loop:
    ldrb    w10, [x0, x9]
    add     w10, w10, #1
    strb    w10, [x0, x9]
    cbnz    w10, .Linc_done
    subs    x9, x9, #1
    b.pl    .Linc_loop
.Linc_done:
    ret

.Lwipe_state:
    mov     x9, #0
    mov     x10, #8
.Lwipe_state_loop:
    str     x9, [x0], #8
    subs    x10, x10, #1
    b.ne    .Lwipe_state_loop
    ret

// Clear DRBG keys, counter, flags, and reserved bytes while retaining the
// continuous RNDR health-test history (last raw word and valid flag).
.Lwipe_state_keep_health:
    ldr     x11, [x0, #K18_RNG_PREVIOUS_RAW]
    ldr     w12, [x0, #K18_RNG_SOURCE_HEALTH]
    mov     x9, #0
    mov     x10, #8
.Lwipe_state_keep_health_loop:
    str     x9, [x0], #8
    subs    x10, x10, #1
    b.ne    .Lwipe_state_keep_health_loop
    str     x11, [x0, #-24]
    str     w12, [x0, #-16]
    ret
.Lwipe_seed:
    stp     x9, x10, [sp, #-16]!
    mov     x9, #0
    mov     x10, #4
.Lwipe_loop:
    str     x9, [x0], #8
    subs    x10, x10, #1
    b.ne    .Lwipe_loop
    ldp     x9, x10, [sp], #16
    ret

.section .bss
.balign 16
.global k18_rng_seed
k18_rng_seed:
    .space 32
.balign 64
.global k18_rng_state
k18_rng_state:
    .space K18_RNG_STATE_BYTES





