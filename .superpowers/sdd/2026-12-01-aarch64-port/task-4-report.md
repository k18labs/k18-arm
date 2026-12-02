# Task 4 report: Ethernet, DHCP, IPv4, and TCP

## Implemented

- Added `net_input` Ethernet filtering and dispatch, ARP replies for the active DHCP lease, IPv4 v4/no-options validation, header checksum validation, and fragment rejection.
- Added bounded DHCP Discover/Offer/Request/ACK/NAK parsing, duplicate-option and bounds checks, lease tracking, T1 unicast renewal, T2 broadcast rebinding, bounded retries, and expiry.
- Added four fixed TCP slots, strict IPv4 pseudo-header checksum validation, SYN/SYN-ACK/ACK establishment, exact sequence/ACK/window checks, bounded receive queues, one-segment-at-a-time writes, retransmission with backoff, and idle expiry.
- Added freestanding byte helpers for the AArch64 objects; no packet-derived allocation is used.
- Added an explicit `K18_TEST_NET` QEMU kernel and loader. That test-only kernel uses fixed XID/ISN values, calls the real virtio and network interfaces, runs `net_poll`, and reports DHCP and TCP progress. The test-only loader accepts the larger protocol smoke ELF; the production loader limit remains unchanged.
- Extended the QEMU socket-backend harness to serve DHCP, perform a TCP/80 handshake, send a deterministic GET, and require the guest ACK of the entire request plus the guest's `K18 ARM TCP connected` marker.

## Known limits

- This is a bounded first TCP implementation, not full K18 parity. It lacks K18's stateless SYN cookies, multi-segment congestion/window behavior, and complete FIN/close handling. The second Task 4 plan item remains unchecked.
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
