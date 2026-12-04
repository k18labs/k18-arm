#include "rng_abi.inc"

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
    mov     x21, xzr             // previous raw word
.Lword:
    mov     x22, #8              // bounded attempts for this word
.Lretry:
#ifdef K18_RNG_TEST
    bl      k18_rng_test_read
#else
    mrs     x0, S3_3_C2_C4_1     // RNDRRS
    cset    x1, cs               // architectural C flag reports validity
#endif
    cbz     x1, .Linvalid
    cbz     x20, .Lstore_word
    cmp     x0, x21
    b.eq    .Lhealth
.Lstore_word:
    str     x0, [x19, x20]
    mov     x21, x0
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





