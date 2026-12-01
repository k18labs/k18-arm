# Task 3 report: Virtio-net MMIO and frame I/O

## Changes

- Added the fixed-capacity `struct frame` API, Virtio MMIO network driver, and DMA allocation/cache/barrier helpers.
- The driver only initializes validated FDT MMIO candidates whose magic and device ID identify a network device. It negotiates only Virtio 1.x and MAC, always uses the modern 12-byte network header, and rejects malformed RX headers. Invalid queue ownership, indices, lengths, and unsupported header state reset the device and fail closed.
- Added fake-register tests for device discovery, unsupported feature handling, queue wrap, descriptor ownership, and RX reposting.
- Added a QEMU socket-backend smoke test for an Ethernet frame and host-observed echo. On installed QEMU 10.2.1 this currently fails closed because RX `num_buffers` is zero when mergeable RX is unselected; do not treat the older passing result below as verification of the current strict driver.
- Added the net-test image and strict payload checks for both normal and network kernels.

## Verification

Command:

```sh
make build/test_virtqueue && build/test_virtqueue
```

Output:

```text
virtio-mmio fake-register and queue tests passed
```

Command:

```sh
make all test qemu-check size-check
```

Relevant output:

```text
Ran 11 tests in 1.765s
OK
K18 ARM boot
K18 ARM terminal fault ESR=00000000f2000019 ELR=000000004ea575ac FAR=0000000000000000
K18 ARM virtio ready mac=525400123456
K18 ARM virtio echo queued
System payload 15311 bytes (kernel 15288, identity 23)
System payload 15327 bytes (kernel 15304, identity 23)
System payload 17967 bytes (kernel 17944, identity 23)
```

The QEMU net smoke passed only after negotiating `VIRTIO_NET_F_MRG_RXBUF` when advertised and using the resulting 12-byte net header for both TX and RX. The smoke's success requires the host UDP socket to receive the exact echoed Ethernet frame as well as the serial echo marker.

## Known limits

- This is frame I/O only; DHCP, ARP, IPv4/TCP, TLS, and HTTP are later plan tasks.
- DMA addressing currently uses identity-mapped RAM and cache maintenance for non-coherent AArch64. An IOMMU or different DMA address model is not implemented.
- The driver accepts only one-buffer mergeable RX packets and negotiates no checksum, segmentation, or other offload features.
- Payload checks include the network-test kernel, at 17,967 bytes including the 23-byte identity blob, leaving 32 bytes below the strict limit.

## Commit

Implementation commit: `3dace6f` (`feat(arm): add virtio-mmio network frame I/O`).

## Fix round 1 review update (2026-12-01)

### Changes made

- Isolated the device-written used ring in a cache-line-aligned allocation rounded up to whole cache lines. Host fake-DMA assertions verify the used ring allocation's start, end, and span alignment.
- Modern Virtio 1.x now always uses the 12-byte network header. The driver negotiates only VERSION_1 and MAC, leaves MRG_RXBUF unselected even if offered, sends TX `num_buffers=0`, and requires RX `num_buffers=1`.
- Used-ring index and completion entries are invalidated and read in order with a read barrier between the observed index and the selected entry.
- Initial RX descriptors are published without notification. The RX queue is notified only after DRIVER_OK is confirmed; runtime descriptor reposts notify normally.
- RX validates the next completion's original descriptor ownership before recycling the previous held frame, so duplicate completions fail closed.
- TX rejects nonzero used lengths. Init and runtime reject FAILED and DEVICE_NEEDS_RESET, even when DRIVER_OK is present.
- Fake MMIO tests now cover MRG absent and offered-but-unselected header framing, RX `num_buffers=1`, pre-DRIVER_OK notification, duplicate RX completion, TX used length, FAILED/NEEDS_RESET, cache-line isolation, and 16-bit avail/used rollover.
- The Task 3 plan checkboxes remain unchecked pending the scoped re-review. The QEMU echo requirement is still unverified on the installed reference QEMU; the smoke emits an explicit failure instead of weakening header validation.

### QEMU RX limitation

Installed QEMU: `QEMU emulator version 10.2.1 (Debian 1:10.2.1+ds-1ubuntu3.3)`.

The spec says that when MRG_RXBUF is not negotiated the device must set `num_buffers` to 1 ([Virtio net device specification](https://raw.githubusercontent.com/oasis-tcs/virtio-spec/master/device-types/net/description.tex), “Processing of Incoming Packets”). QEMU's modern VERSION_1 path selects the 12-byte `virtio_net_hdr_mrg_rxbuf` size ([QEMU virtio-net source](https://github.com/qemu/qemu/blob/master/hw/net/virtio-net.c)), but this installed QEMU returned zero in the RX `num_buffers` field when MRG_RXBUF was not selected. The driver rejects that malformed header and resets the device, so no host-observed echo occurs.

Local `virtio-net-device,help` lists `mrg_rxbuf=<bool>` but no `vnet_hdr` setting; QEMU's documented socket UDP backend has no vnet-header toggle ([QEMU invocation documentation](https://www.qemu.org/docs/master/system/invocation.html)). I did not negotiate MRG_RXBUF just to work around this invalid header. The Task 3 QEMU echo checkbox remains incomplete until a compliant QEMU/device path can verify it.

Exact QEMU smoke output:

```text
K18 ARM timer verified
K18 ARM W^X map verified
K18 ARM virtio ready
T2
QEMU RX header failure: modern 12-byte header reports num_buffers=0 with MRG_RXBUF unselected; host-observed RX echo is unverified (host_datagrams=0)
```

### Fix-round verification

Command:

```sh
make build/test_virtqueue && build/test_virtqueue
```

Output:

```text
virtio-mmio fake-register and queue tests passed
```

Command:

```sh
make clean all test qemu-check size-check
```

Results: the host test binaries passed, all 11 Python tests passed (`OK`), normal QEMU boot passed, and the terminal-fault QEMU check passed. `qemu-check` then stopped at the expected QEMU RX conformance failure above, so its trailing `size-check` target was not run in that command.

Command:

```sh
make size-check
```

Output:

```text
System payload 15311 bytes (kernel 15288, identity 23)
System payload 17967 bytes (kernel 17944, identity 23)
```

Both checked payloads are strictly below 18,000 bytes. `git diff --check` reported no whitespace errors.

## Follow-up: packet DMA cache-line isolation

Packet RX and TX allocations now use the detected AArch64 D-cache line size as
their base alignment. Their 2,048-byte descriptor strides are compile-time
checked to remain multiples of the largest supported line (256 bytes), so each
device-written RX buffer and CPU-written TX buffer occupies exclusive cache
lines. The driver only accepts line sizes from 16 through 256 bytes; larger
values fail during isolated used-ring allocation before queue cache maintenance
or packet-buffer setup. CTR_EL0 encodes line size as a power of two.

The fake-MMIO test runs initialization at 128- and 256-byte lines and checks
that all RX and TX descriptor addresses are line-aligned and each buffer stride
preserves alignment. It also verifies that a 512-byte line size fails closed.
The QEMU RX echo status remains unresolved and the Task 3 plan checkbox remains
unchecked.

Validation command:

```sh
make all test size-check
```

Result: all host C tests passed, all 11 Python tests passed (`OK`), and both
payload size checks passed:

```text
System payload 15311 bytes (kernel 15288, identity 23)
System payload 17999 bytes (kernel 17976, identity 23)
```

Focused test command:

```sh
make build/test_virtqueue && build/test_virtqueue
```

Output:

```text
virtio-mmio fake-register and queue tests passed
```

QEMU RX echo was not rerun in this cache-layout-only change; the previous
recorded QEMU 10.2.1 RX-header limitation still applies. `git diff --check`
reported no whitespace errors.

## Independent re-review (2026-12-01)

The scoped re-review approved the packet cache-line isolation fix. It confirmed
runtime cache-line alignment, 2,048-byte buffer strides divisible by the largest
supported line size (256 bytes), fail-closed rejection outside the supported
16–256-byte range, and test coverage for 128-, 256-, and 512-byte line sizes.
No additional issues were found in that scoped fix. The QEMU RX echo remains
unverified, so only the first three Task 3 plan items are marked complete.
