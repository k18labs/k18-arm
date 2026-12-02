# Task 4 report: Ethernet, DHCP, IPv4, and TCP

## Implemented

- Added `net_input` Ethernet filtering and dispatch, ARP replies for the active DHCP lease, IPv4 v4/no-options validation, header checksum validation, and fragment rejection.
- Added bounded DHCP Discover/Offer/Request/ACK/NAK parsing, duplicate-option and bounds checks, lease tracking, T1 unicast renewal, T2 broadcast rebinding, bounded retries, and expiry.
- Added four fixed TCP slots, strict IPv4 pseudo-header checksum validation, SYN cookies, exact in-order receive sequence checks, bounded receive queues, a four-segment-per-connection transmit queue, advertised-window-limited streaming writes, cumulative and partial ACK processing, retransmission with backoff, local FIN, peer half-close, and TIME_WAIT expiry.
- Added freestanding byte helpers for the AArch64 objects; no packet-derived allocation is used.
- Added an explicit `K18_TEST_NET` QEMU kernel and loader. That test-only kernel uses fixed XID/ISN values, calls the real virtio and network interfaces, runs `net_poll`, and reports DHCP and TCP progress. The test-only loader accepts the larger protocol smoke ELF; the production loader limit remains unchanged.
- Extended the QEMU socket-backend harness to serve DHCP, perform a TCP/80 handshake, send a deterministic GET, and require the guest ACK of the entire request plus the guest's `K18 ARM TCP connected` marker.

## Known limits

- TCP remains bounded rather than full K18 parity: four fixed slots and four 1,200-byte TX buffers per slot (19,200 bytes of TX payload storage), plus receive queues. The queue rejects writes that exceed available fixed slots; callers must retry after ACKs. It respects the latest accepted peer window and retransmits timed-out segments, but does not implement congestion avoidance/fast retransmit, SACK, window scaling, WL1/WL2 stale-window tracking, or out-of-order receive reassembly. The RX path accepts only exact in-order data.
- Per-segment and FIN RTO starts at 1 second and doubles after each retransmission (2, 4, 8, 16, then 32 seconds), with five retransmissions allowed. A 60-second connection idle limit can end a flight before the final 32-second retry interval expires. `net_tcp_close(slot)` sends FIN after queued response bytes are acknowledged. Active close uses FIN_WAIT1/2 and TIME_WAIT; peer-first close supports response draining and LAST_ACK. TIME_WAIT is 120 seconds.
- The QEMU protocol image is test-only and exceeds the release payload limit. The runtime smoke does not claim a production-sized image or HTTP response serving; those remain blocked on size reduction and later application/TLS tasks.
- `net_init` requires the caller to provide an unpredictable XID and sequence seed before production use. The fixed values exist only in the protocol smoke kernel until Task 5 supplies runtime entropy.
- IPv4 options, IP fragments, TCP out-of-order data, TCP options outside the bounded parser, and frames larger than 1,518 bytes are rejected or ignored. IPv6 is Task 8.

## Verification

Command:

```sh
make build/test_net build/test_virtqueue net-objects && build/test_net && build/test_virtqueue
```

Output:

```text
Ethernet, DHCP, IPv4, TCP, checksum tests passed
virtio-mmio fake-register and queue tests passed
```

Sanitizer command:

```sh
clang -DK18_NET_HOST_TEST -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -g -Iinclude -Isrc/net test/test_net.c src/net/arp.c src/net/checksum.c src/net/dhcp.c src/net/ethernet.c src/net/ipv4.c src/net/memory.c src/net/tcp.c -o build/test_net_asan && build/test_net_asan
```

Output:

```text
Ethernet, DHCP, IPv4, TCP, checksum tests passed
```

Full host and QEMU command (clean build, followed by a final rerun after the last host-test refinement):

```sh
make clean all test net-objects qemu-check
make test net-objects qemu-check
```

Result: exit status 0; all C tests passed; all 11 Python tests passed; normal UEFI boot, terminal-fault check, Task 3 frame echo, and Task 4 QEMU protocol check passed. Protocol-kernel serial output:

```text
K18 ARM network ready
K18 ARM DHCP bound
K18 ARM TCP connected
```

The protocol harness only returns successfully after the host has received the guest's ACK covering the full GET payload.

Strict size command:

```sh
make size-check
```

The production boot kernel and Task 3 network test kernel pass at 15,311 and 17,999 bytes. The Task 4 protocol test kernel is 23,176 bytes; plus the 23-byte identity, its measured system payload is 23,199 bytes. `size-check` fails as intended with `System payload must be strictly below 18,000 bytes`, an overage of 5,199 bytes. The release gate was not relaxed.

`git diff --check` reported no whitespace errors.

## DHCP server-validation and renewal fix

- DHCP input now receives the Ethernet source MAC. An OFFER is accepted only from a direct on-link server whose IPv4 source equals option 54; relay replies (`giaddr != 0`) are explicitly unsupported and ignored. The accepted server MAC is retained for renewals.
- ACK and NAK messages are checked for a valid direct server identity before lease fields are changed. During SELECTING/REQUESTING and T1 RENEWING, both server identifier/source IP and Ethernet source MAC must match the selected server. A NAK is validated by identity alone, so standard `yiaddr=0` NAKs without mask options are accepted. During T2 REBINDING, the selected server still requires its saved MAC; a different direct on-link server may answer, as DHCP rebinding permits, and must have a matching source IP/server identifier and subnet.
- T1 sends DHCPREQUEST with `ciaddr`, the lease IP as source, and unicast Ethernet/IP destinations to the learned server. T2 sends DHCPREQUEST with `ciaddr`, broadcast flag, and Ethernet/IP broadcast destinations. Neither renewal includes option 50 or 54. Server-provided options 58/59 are honored only when `0 < T1 < T2 < lease`; otherwise ACK is ignored without changing the current lease. Defaults are half lease and seven-eighths lease.
- Added host coverage for rogue ACK/NAK rejection, same-IP/server-ID replies with a mismatched MAC, selected-server ACK/NAK including a zero-yiaddr/maskless NAK, renewal ACK, T1 unicast L2/L3 framing, T2 broadcast framing/options, and acceptance of a valid alternate direct server while rebinding.

Commands and results:

```sh
make clean all test net-objects qemu-check
# exit 0; host tests and existing QEMU boot/virtio echo/DHCP+TCP checks passed
clang -DK18_NET_HOST_TEST -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -g -Iinclude -Isrc/net test/test_net.c src/net/arp.c src/net/checksum.c src/net/dhcp.c src/net/ethernet.c src/net/ipv4.c src/net/memory.c src/net/tcp.c -o build/test_net_asan && build/test_net_asan
# Ethernet, DHCP, IPv4, TCP, checksum tests passed
make size-check
# expected exit 2: production 15,311 bytes; Task3 network image 17,999 bytes;
# separate Task4 test kernel 23,912 + 23-byte identity = 23,935 bytes (5,935 over cap)
```

The QEMU network harness currently advertises a 60-second lease and its protocol kernel halts after TCP success, while the smoke deadline is shorter than T1. QEMU T1/T2 renewal therefore remains unverified. DHCP relay and off-link DHCP servers are unsupported by design; a router or neighbor-resolution path is not implemented for renewal unicast.

### DHCP review follow-up

- Selected-server ACK/NAK validation now compares both source IP/server identifier and Ethernet source MAC against the OFFER's saved server identity during REQUESTING and RENEWING. During REBINDING, the same server still requires its saved MAC; a different direct on-link server can answer if its identifier/source IP and subnet match.
- NAKs validate server identity without requiring `yiaddr` or subnet options, allowing the standard zero-yiaddr, maskless NAK form. Added regressions for same-IP/server-ID wrong-MAC ACK, realistic NAK acceptance/lease clearing, and alternate direct-server ACK during T2.

Follow-up verification:

```sh
make clean all test net-objects qemu-check
# exit 0; host suite, QEMU boot/fault, Virtio echo, and DHCP/TCP protocol smoke passed
clang -DK18_NET_HOST_TEST -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -g -Iinclude -Isrc/net test/test_net.c src/net/arp.c src/net/checksum.c src/net/dhcp.c src/net/ethernet.c src/net/ipv4.c src/net/memory.c src/net/tcp.c -o build/test_net_asan && build/test_net_asan
# Ethernet, DHCP, IPv4, TCP, checksum tests passed
make size-check
# expected exit 2; production 15,311 bytes and Task3 network image 17,999 bytes;
# Task4 test payload 24,111 bytes (6,111 over the strict cap)
```

## Follow-up: stateless SYN cookies (2026-12-01)

The TCP listener now sends HMAC-SHA256 SYN cookies without allocating a connection slot for a half-open peer. The cookie authenticates the local/peer IP and ports, client initial sequence, per-boot sequence nonce, full minute epoch, and MSS code. The 32-bit wire value carries a 24-bit authenticator, low five epoch bits, and a three-bit MSS code; validation recomputes the authenticator for the current and prior two full epochs to avoid accepting an old cookie after the five-bit epoch wraps. Peer MSS is rounded down to one of eight safe values. SYN-ACK advertises the server's 1,200-byte MSS.

`net_init` now requires a 32-byte nonzero cookie key. Production callers must draw it from the runtime DRBG; the protocol test image uses a fixed test-only key. The production boot image still does not link the network service, so production key generation/integration remains a release prerequisite.

Tests added for no-slot-on-SYN behavior, tuple binding, invalid and expired cookie rejection, MSS encoding/recovery, zero-key rejection, and four-slot bounds after valid ACKs. Existing sequence, data, retransmission, and QEMU GET handshake checks continue to pass.

Verification:

```text
make test net-protocol-check
# exit 0; C tests pass; 21 Python tests pass (2 Wycheproof tests skipped because K18_CRYPTO_LIB is not set)
# Valgrind taint check passes; intentional secret-branch regression detected
# QEMU DHCP bound; K18 ARM TCP connected
clang -DK18_NET_HOST_TEST -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -g -Iinclude -Isrc/net test/test_net.c src/net/arp.c src/net/checksum.c src/net/dhcp.c src/net/ethernet.c src/net/ipv4.c src/net/memory.c src/net/tcp.c src/crypto/hash.c -o build/test_net_asan && build/test_net_asan
# Ethernet, DHCP, IPv4, TCP, checksum tests passed
```

The protocol test kernel is 26,632 bytes; plus the 23-byte identity, its system payload is 26,655 bytes, 8,655 above the strict 18,000-byte limit. The production boot image remains 15,311 bytes because it does not yet include the network service.

## Follow-up: bounded TCP streaming and close states (2026-12-01)

Replaced the single saved Ethernet frame with four fixed per-connection payload segments. `net_tcp_write` copies up to four MSS-sized segments into that queue and returns false when the caller must retry after space is freed. The sender emits segments only while their end sequence fits inside the peer's advertised window, pauses at a zero window, resumes when an accepted ACK opens the window, frees cumulatively acknowledged segments, and trims partially acknowledged prefixes. Each sent segment has bounded exponential retransmission and retry exhaustion closes the slot. This is a fixed flight limit, not a congestion-control algorithm.

Added `net_tcp_close(slot)`. It drains queued data before sending FIN, supports the peer sending FIN first while the caller finishes a response, tracks FIN retransmission, uses LAST_ACK for passive close and FIN_WAIT1/2 plus CLOSING/TIME_WAIT for active/simultaneous close, and retains TIME_WAIT for 120 seconds (restarting it for a duplicate FIN). Data and FIN use a 1-second initial RTO, exponential backoff through 32 seconds, five retransmissions maximum, and a 60-second idle cutoff. Host tests cover multi-segment window flight, zero-window pause/resume, partial ACK retransmission, active TIME_WAIT, and peer-FIN response drain/LAST_ACK.

Remaining parity gaps: no congestion avoidance, slow start, fast retransmit, or SACK; no receive reassembly for out-of-order segments; no window-scale option; and no RFC WL1/WL2 tracking for stale window advertisements. The server still exposes a small fixed write queue, so applications must retry when it is full. The production kernel still does not link the network service or source its cookie key from production DRBG; the QEMU network protocol image remains above the 18,000-byte payload cap.

Verification:

```text
clang -DK18_NET_HOST_TEST -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -g -Iinclude -Isrc/net test/test_net.c src/net/arp.c src/net/checksum.c src/net/dhcp.c src/net/ethernet.c src/net/ipv4.c src/net/memory.c src/net/tcp.c src/crypto/hash.c -o build/test_net_asan.exe
build/test_net_asan.exe
# Ethernet, DHCP, IPv4, TCP, checksum tests passed
make net-protocol-check
# QEMU DHCP bound; K18 ARM TCP connected
python3 tools/qemu-net-smoke.py build/k18-arm-network-test.img --renewal --timeout 35
# QEMU DHCP renewal verified: T1 unicast, T2 broadcast, rebinding ACK accepted
```

The complete host suite and rebuilt QEMU protocol smoke passed under WSL. The renewal smoke passed against the freshly built protocol image using the harness directly. A subsequent `make net-renewal-check` rebuild was blocked by a concurrent loader edit in the shared tree (`kernel_name` redefinition and undefined `EFI_BAD_BUFFER_SIZE`), so the current target cannot be reported as clean. Windows `make test` was not used for final verification because it encounters mixed-platform build artifacts. This completes the bounded TCP port work, not full K18 TCP parity.
