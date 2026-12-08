// Link-only stubs for the manifest provenance build. Runtime vectors and the
// real RNG behavior are exercised by the dedicated generated-vector models.
.section .text.boot,"ax"
.balign 4
.global _start
_start:
    b _start

.section .text.p256_test_stub,"ax"
.global k18_random_bytes
.type k18_random_bytes, %function
k18_random_bytes:
    mov x0, #1
    ret
.size k18_random_bytes, .-k18_random_bytes
