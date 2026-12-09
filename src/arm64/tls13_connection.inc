// SPDX-License-Identifier: Apache-2.0
.ifndef K18_TLS13_CONNECTION_INC
.equ K18_TLS13_CONNECTION_INC, 1
// Private AAPCS64 ABI for one serially accessed, caller-owned TLS 1.3 server.
// init(ctx, immutable EE+Certificate bytes, length, immutable BE scalar32,
//      exclusive absolute deadline). Identity buffers live through server flight.
// input/output(ctx, input, exact bytes, output, capacity, monotonic now).
// input consumes one complete TLS record. NONE means wait for another record.
// WIRE is an ordered stream of complete TLS records. DATA may have length zero.
// output protects one application fragment (0..16384 bytes) after ESTABLISHED.
// tick(ctx, now) enforces the same deadline during idle periods. The optional
// set_deadline(ctx, new_absolute_deadline, now) refreshes only a live context;
// it rejects a non-future deadline and expires/wipes a context whose old
// deadline has already elapsed. Caller obtains ticks from a monotonic physical
// counter and chooses a non-wrapping deadline.
// shutdown(ctx, output, capacity, now) emits one close_notify (WIRE) in the
// current write epoch and erases the connection. PEER_CLOSED reports peer
// close_notify, which is plaintext between HRR and the second ClientHello.
// Further input is ignored. Established connections may still
// send application data until shutdown. A peer closure before client Finished
// permits only shutdown. close(ctx) immediately erases
// the whole context without output. A zero context is closed. Only explicit
// init starts a new epoch. A terminal protocol, crypto, budget, timeout or
// capacity error likewise erases the context. Protocol and record-limit errors
// publish a fatal alert when its framing/key epoch is known and output can hold
// it; status remains the original error and event is CONN_FATAL_WIRE.
// Authentication/deprotection errors never emit an alert because an
// unauthenticated record must not trigger a response. Timeouts, internal
// crypto errors, and state/argument errors erase without a wire alert.
// Arguments name mapped, disjoint spans outside the private stack. A zero-byte
// span may be null. ctx is 16-byte aligned. Long-term identity belongs to the
// caller. Every terminal error erases all keys. A caller receiving a nonzero
// status with CONN_FATAL_WIRE must drain x1 bytes, then close the TCP stream;
// all other errors return x1=x2=0. A too-small output buffer suppresses alert
// output but still erases the context.
// Returns x0=status (0 success), x1=published bytes, x2=event.
.equ CONN_OK,            0
.equ CONN_ARGUMENT,      1
.equ CONN_STATE,         2
.equ CONN_PROTOCOL,      3
.equ CONN_CRYPTO,        4
.equ CONN_LIMIT,         5
.equ CONN_TIMEOUT,       6
.equ CONN_NONE,          0
.equ CONN_WIRE,          1
.equ CONN_ESTABLISHED,   2
.equ CONN_DATA,          3
.equ CONN_CLOSED,        4
.equ CONN_PEER_CLOSED,   5
.equ CONN_FATAL_WIRE,    6
.equ CONN_MAX_OUTPUT,    65536
.equ CONN_MAX_HANDSHAKE_RECORDS, 64
.equ CONN_RECORD_LIMIT,  (1 << 20)
.equ CONN_STACK,         (40*1024)
.equ CONN_BYTES,         (120 * 1024)
// Internal offsets. Only the model inspects or seeds these for boundary tests.
.equ C_STATE,    0
.equ C_CANCELED, 4
.equ C_DEADLINE, 8
.equ C_APP_RX,  16
.equ C_APP_TX,  64
.equ C_HS_RX,  112
.equ C_FIN_KEY,160
.equ C_DIGEST, 192
.equ C_USED,   224
.equ C_RECORDS,232
.equ C_ID,     240
.equ C_ID_LEN, 248
.equ C_SCALAR, 256
.equ C_TRACE,  272
.equ C_VIEW,   304
.equ C_RETRY_HASH,368
.equ C_HS_TX,  400
.equ C_RANDOM, 448
.equ C_PRIVATE,480
.equ C_PUBLIC, 512
.equ C_SHARED, 544
.equ C_SCHED,  576
.equ C_APP,    800
.equ C_REQUEST,928
.equ C_HELLO,  1024
.equ C_TRACE_BUF,4096
.equ C_WORK,   (68 * 1024)
.equ C_WORK_CAP, (CONN_BYTES-C_WORK)
.equ C_RETRY_CANON, (C_WORK+20*1024)
.equ C_HAD_SHARE_EXT, 1160
.equ C_EXPECT_HELLO, 1
.equ C_EXPECT_RETRY, 2
.equ C_EXPECT_FIN,   3
.equ C_ACTIVE,       4
.equ C_PEER_CLOSED,  5
.equ C_PREAUTH_CLOSED,6
.equ C_RETRY_CLOSED, 7
.endif
