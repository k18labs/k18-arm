// SPDX-License-Identifier: Apache-2.0
// Test-only TLS setup after the network runtime obtains a DHCP lease.
#include "tls13_connection.inc"
#include "identity.inc"

.equ K18_TLS_TEST_PORT, 18443
.equ K18_TLS_TEST_TIMEOUT_SECONDS, 30

.section .text.net_tls_test,"ax"
.balign 4
.global k18_tls_tcp_test_after_dhcp
.type k18_tls_tcp_test_after_dhcp,%function
k18_tls_tcp_test_after_dhcp:
    stp     x19, x30, [sp, #-16]!
    bl      k18_rng_init
    cbnz    x0, .Ltls_test_rng_failed
    bl      k18_clock_frequency
    cbz     x0, .Ltls_test_clock_failed
    mov     x19, x0
    mov     x1, x0
    mov     x0, #K18_TLS_TEST_PORT
    bl      k18_net_service_init
    cbnz    x0, .Ltls_test_done

    // The validated clock frequency is at most 10 GHz. Reject a wrapping deadline.
    bl      k18_clock_read
    mov     x9, #K18_TLS_TEST_TIMEOUT_SECONDS
    mul     x9, x19, x9
    adds    x4, x0, x9
    b.cs    .Ltls_test_clock_failed
    adrp    x0, .Ltls_test_connection
    add     x0, x0, :lo12:.Ltls_test_connection
    adrp    x1, k18_tls_ee_cert_flight
    add     x1, x1, :lo12:k18_tls_ee_cert_flight
    mov     x2, #K18_TLS_EE_CERT_FLIGHT_BYTES
    adrp    x3, k18_tls_p256_private_scalar_be
    add     x3, x3, :lo12:k18_tls_p256_private_scalar_be
    bl      k18_tls13_connection_init
    b       .Ltls_test_done

.Ltls_test_rng_failed:
    mov     x19, x0
    adr     x1, .Ltls_test_rng_marker
    mov     x2, #(.Ltls_test_rng_marker_end-.Ltls_test_rng_marker)
    bl      write_qemu_line
    mov     x0, x19
    b       .Ltls_test_done
.Ltls_test_clock_failed:
    mov     x0, #1
.Ltls_test_done:
    ldp     x19, x30, [sp], #16
    ret
.size k18_tls_tcp_test_after_dhcp, .-k18_tls_tcp_test_after_dhcp

.Ltls_test_rng_marker:
    .ascii "K18 ARM TLS test RNG init failed\r\n"
.Ltls_test_rng_marker_end:

.section .bss.net_tls_test,"aw",%nobits
.balign 16
.Ltls_test_connection:
    .skip CONN_BYTES
