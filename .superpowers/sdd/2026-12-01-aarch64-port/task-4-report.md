# Task 4 report: Ethernet, DHCP, IPv4, and TCP

## Implemented

- Added `net_input` Ethernet filtering and dispatch, ARP replies for the active DHCP lease, IPv4 v4/no-options validation, header checksum validation, and fragment rejection.
- Added bounded DHCP Discover/Offer/Request/ACK/NAK parsing, duplicate-option and bounds checks, lease tracking, renewal, exponential retries, and source-address rules for selecting versus renewing.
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
