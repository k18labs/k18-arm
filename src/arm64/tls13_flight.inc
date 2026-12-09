// SPDX-License-Identifier: Apache-2.0
.ifndef K18_TLS13_FLIGHT_INC
.equ K18_TLS13_FLIGHT_INC, 1
#include "tls13_transcript.inc"

// k18_tls13_server_flight(x0=8-byte-aligned, writable request).
// Five (byte pointer, byte count) pairs, followed by a mutable transcript
// length. All fields are native u64. Buffers may be unaligned. The five
// advertised spans, request and private stack must be pairwise disjoint.
.equ FLIGHT_TRANSCRIPT,          0
.equ FLIGHT_TRANSCRIPT_CAP,      8
.equ FLIGHT_OUTPUT,             16
.equ FLIGHT_OUTPUT_CAP,         24
.equ FLIGHT_IDENTITY,           32
.equ FLIGHT_IDENTITY_LEN,       40
.equ FLIGHT_SCALAR,             48
.equ FLIGHT_SCALAR_LEN,         56
.equ FLIGHT_FINISHED_KEY,       64
.equ FLIGHT_FINISHED_KEY_LEN,   72
.equ FLIGHT_TRANSCRIPT_LEN,     80
.equ FLIGHT_REQUEST_BYTES,      88

// The caller supplies validated complete handshake messages through ServerHello
// in the transcript, the build tool's EE+Certificate bytes and matching scalar,
// and the derived server finished_key. Both keys have exactly 32 bytes.
// Reserve identity_len + 116 bytes in output and at the end of the transcript:
// up to 80 for CertificateVerify and 36 for Finished. Actual DER lengths vary.
// Success appends complete messages, advances transcript_len, and returns
// x0=0, x1=actual flight length. Output then contains exactly that flight.
// Failure returns x1=0 and preserves output, prefix and transcript_len; bytes
// appended before a crypto failure are zeroed. Caller serializes access.
// For a transcript state, pass its BUFFER, CAPACITY and USED fields. Copy
// FLIGHT_TRANSCRIPT_LEN back to USED only after the complete flight succeeds.
.equ FLIGHT_MAX_TRANSCRIPT,  K18_TLS13_TRANSCRIPT_MAX
.equ FLIGHT_MAX_TRAILER,       116
.equ FLIGHT_STACK,            8192
.equ FLIGHT_OK,                  0
.equ FLIGHT_ARGUMENT,            1
.equ FLIGHT_LENGTH,              2
.equ FLIGHT_OVERLAP,             3
.equ FLIGHT_FORMAT,              4
.equ FLIGHT_CAPACITY,            5
.equ FLIGHT_CRYPTO,              6
.endif
