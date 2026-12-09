# Coherent Shared-Ring DMA Implementation Plan

See the [coherent shared-ring DMA contract](../specs/2026-12-08-coherent-shared-ring-dma-design.md).

## Task 1. DMA ownership and address validation

- Preserve the 64-byte DMA record. Use owner 3 for device-write/CPU-read sharing and owner 4 for device-read/CPU-write sharing.
- Require coherent mode, exact active registry slot provenance, valid full-allocation geometry, and the expected owner. Apply the 39-bit ceiling before page allocation and during record validation.
- Use a store barrier before ownership publication. Use a load barrier to acquire device writes or a store barrier to release CPU writes, leaving ownership unchanged.
- Test allowed and rejected operations, aperture bounds, and coherent and noncoherent models.

## Task 2. Queue role validation and isolated probe

- Require owner 4 for descriptor and available rings and owner 3 for used rings. Reject inverse and exclusive ownership for ring records and reject noncoherent queues. Packet buffers retain exclusive ownership.
- Publish `avail.idx` after releasing CPU writes to an available slot and its descriptor. Edit only entries that are reusable. For completion, observe `used.idx` and acquire before reading the element.
- Check `DRIVER_OK` for correct sharing directions in both queues. Reject either inverse direction, an exclusive ring record, and a noncoherent registry with the otherwise correct owners.
- Run the isolated live probe and product checks. Verify the probe completes TX/RX, reuses buffers, and obtains a DHCP lease. Verify the product excludes probe symbols and stock firmware fails closed.
- Keep work scoped to the transport, model, and probe. Leave product source selection to the product integration.

## Verification

```sh
python3 -m unittest discover -s test -p test_dma_model.py -v
python3 -m unittest discover -s test -p test_virtio_mmio_model.py -v
make phase2-virtio-hw-probe-check
make phase2-product-check
git diff --check
```
