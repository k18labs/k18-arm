// SPDX-License-Identifier: Apache-2.0
.ifndef K18_TLS13_FINISHED_ABI_INC
.equ K18_TLS13_FINISHED_ABI_INC, 1

// RFC 9846 section 4.5.3. All arguments are pointer/length pairs in x0..x5.
// k18_tls13_server_finished(out, out_bytes, server_finished_key, key_bytes,
//                           transcript_hash, hash_bytes)
// k18_tls13_verify_client_finished(received, received_bytes, client_finished_key,
//                                  key_bytes, transcript_hash, hash_bytes)
// Pass the sender's derived finished_key and SHA-256 of all prior handshake
// messages, excluding the Finished being computed. out/received hold just
// the verify_data body. Each span is exactly 32 bytes and may be unaligned.
// Spans must be pairwise disjoint and outside the stack region below.
// Returns status in x0. On failure all caller buffers retain their contents.
// Verification has no output buffer and compares all 32 bytes.
.equ K18_TLS13_FINISHED_OK,        0
.equ K18_TLS13_FINISHED_ARGUMENT,  1
.equ K18_TLS13_FINISHED_LENGTH,    2
.equ K18_TLS13_FINISHED_OVERLAP,   3
.equ K18_TLS13_FINISHED_CRYPTO,    4
.equ K18_TLS13_FINISHED_AUTH,      5
.equ K18_TLS13_FINISHED_BYTES,    32
// 64-byte wrapper, 2368-byte HMAC, 416-byte SHA. Wiped after invoking HMAC.
.equ K18_TLS13_FINISHED_STACK,  2848
.endif
