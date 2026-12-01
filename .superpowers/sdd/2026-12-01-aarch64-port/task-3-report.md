# Task 3 report: Virtio-net MMIO and frame I/O

## Changes

- Added the fixed-capacity `struct frame` API, Virtio MMIO network driver, and DMA allocation/cache/barrier helpers.
- The driver only initializes validated FDT MMIO candidates whose magic and device ID identify a network device. It negotiates Virtio 1.x plus MAC, and negotiates mergeable RX only when offered. Header length follows that negotiated feature; merged RX is bounded to one buffer. Invalid queue ownership, indices, lengths, and unsupported header state reset the device and fail closed.
- Added fake-register tests for device discovery, unsupported feature handling, queue wrap, descriptor ownership, and RX reposting.
- Added a QEMU socket-backend smoke test that sends an Ethernet frame and requires the host socket to observe the echoed Ethernet frame.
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
