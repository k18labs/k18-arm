# Coherent shared-ring DMA contract

The virtio split queues use two distinct sharing directions. The queue validator requires a coherent DMA registry and the matching owner for each exact allocation record.

| Ring | Required owner | CPU access | Device access |
|---|---|---|---|
| Descriptor and available | `K18_DMA_OWNER_DEVICE_READ_SHARED_WRITE` (4) | Writes only to reusable entries | Reads published entries |
| Used | `K18_DMA_OWNER_DEVICE_WRITE_SHARED_READ` (3) | Reads completed entries | Sole writer |

Queue activation rejects swapped sharing directions and exclusive owners for these rings. Packet buffers continue to use the exclusive DMA ownership operations. All DMA allocations stay within the 39-bit identity map aperture.

## Publication and completion

When preparing a descriptor or available entry, the CPU must hold the relevant software ownership and must not modify slots the device can still consume. For each new entry it writes the descriptor and stages the available slot, then executes the store release barrier before advancing `avail.idx`. The driver validates descriptor ownership and bounds, and keeps the index unchanged if submission fails before publication.

The device publishes a used element before advancing `used.idx`. The CPU reads `used.idx` first. When it observes an advance, it calls `k18_dma_shared_read_acquire` before reading the element and validates the descriptor ID and length before reusing a slot or reclaiming the packet buffer. A stale read of the index delays completion.

## DMA registry

Both sharing directions require coherent mode from the validated platform data. The transition requires CPU ownership, exact active registry slot provenance, and the entire allocation. The transition executes `dmb oshst` before storing the new owner. `k18_dma_shared_write_release` executes `dmb oshst` for owner 4. `k18_dma_shared_read_acquire` executes `dmb oshld` for owner 3. Neither operation changes ownership. Exclusive operations and operations for the opposite sharing direction reject each shared owner.

The software owner checks do not enforce hardware isolation. The driver relies on a coherent device, valid split-ring ordering, and observed completion before reuse. Noncoherent and unknown coherency profiles are unsupported.

## Acceptance

The DMA model checks both sharing directions, barrier ordering, wrong owners, full-range checks and 39-bit bounds, and noncoherent rejection. The virtio model requires `DRIVER_OK` with the correct pair of directions and rejects swapped, exclusive, and noncoherent ring records. The isolated strict QEMU probe checks live TX and RX completion, buffer reuse, and a DHCP lease. The product build uses the production transport backend and excludes probe code.
