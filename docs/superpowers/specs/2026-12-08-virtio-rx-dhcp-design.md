# Virtio RX and DHCP Offer Design

## Intent

Extend the isolated strict-QEMU virtio smoke into a bounded request/response test. The guest posts RX buffers before device activation, sends a DHCP Discover, accepts exactly one valid DHCP Offer from a deterministic host-side Ethernet peer, and proves used-ring completion and safe buffer reclamation. This connects existing DHCP assembly to the live virtio path without changing the shipped product.

## Goals

- Keep strict FDT, EFI memory-map, MMU authorization, coherent-DMA, and 39-bit aperture checks unchanged.
- Configure bounded RX descriptors and buffers before `DRIVER_OK`; do not write a device-owned ring or buffer.
- Reuse the existing DHCP client/parser and packet helpers where their interfaces fit.
- Use a local QEMU socket backend and a host-side peer with bounded packet framing, packet sizes, and deadlines.
- Require evidence of the guest Discover, a valid received Offer, and validated RX used-ring completion.
- Keep changes out of `tools/phase2-build/arm-product.json` and out of normal product artifacts.

## Non-goals

- No product manifest enablement or shipped network service.
- No DHCP Request/ACK lease binding in this milestone.
- No general purpose TCP/IP runtime, DNS, TLS, or HTTP integration.
- No weakening of the strict firmware or DMA gates.

## Approaches

1. **Use QEMU user networking.** It offers a realistic built-in DHCP service, but the guest still needs to generate DHCP and its outputs are less deterministic for exact tests.
2. **Use a QEMU TCP socket backend with a bounded host Ethernet peer (selected).** The peer reads and validates the guest's DHCP Discover, returns a deterministic Offer in QEMU's length-prefixed Ethernet framing, and verifies all values. This is repeatable and keeps protocol expectations explicit.
3. **Inject a synthetic RX frame without DHCP.** This would test queue mechanics alone but would not connect the already implemented DHCP parser/client to live I/O.

The socket peer is selected because it gives a controlled request/response path while leaving product networking disabled. QEMU's socket backend sends a four-byte big-endian length followed by the Ethernet frame; implementation must verify this framing against the pinned QEMU version used by project checks.

## Architecture

The test-only assembly probe builds a DHCP Discover using existing client code and wraps it in bounded Ethernet/IPv4/UDP headers. It initializes a small, fixed RX descriptor set with page-backed buffers, sets descriptor ownership and available entries before activation, and keeps RX used-ring memory shared-read as already established by the DMA contract. It publishes and notifies TX, then polls used rings with both a physical-counter deadline and an iteration limit. RX completion must validate index movement, descriptor ID, used length, and buffer capacity before returning the descriptor to CPU ownership. The guest passes the bounded UDP payload to the DHCP parser/client and emits a success marker only after an Offer matches the expected transaction ID and client MAC.

The test probe requires `VERSION_1` and `MRG_RXBUF` because QEMU 10.2.1 leaves the receive `num_buffers` field unwritten without the latter. Each posted RX buffer can hold the entire Ethernet frame and its virtio header. The probe requires one used entry and `num_buffers=1` before parsing the frame. No multi-buffer reassembly is needed for this exchange.

The host runner opens a listener on an ephemeral loopback port and starts QEMU in socket connect mode. The peer reads one bounded frame record, validates the Discover and its source/destination fields, builds one Offer from fixed test values, sends it with the QEMU framing, and reads through the connection close to check for extra traffic. Serial markers are ordered and the host requires exactly one successful Discover/Offer exchange.

## Security and resource rules

- Never trust socket record lengths, Ethernet/IP/UDP lengths, DHCP lengths, queue indices, descriptor IDs, or used lengths; reject overflow and out-of-range values before reading or writing.
- Set finite independent deadlines and iteration caps for QEMU serial, peer connect/read/write, TX completion, and RX completion.
- Only reclaim an RX buffer after validated used-ring completion. On malformed completion or timeout, leave device-owned resources unavailable for reuse.
- Bind the host listener to `127.0.0.1` on an ephemeral port before launching QEMU. Keeping the listener open through the exchange avoids a port handoff race.
- The test probe, network stack, DMA, and virtio backend remain absent from the normal product manifest and ELF.

## Acceptance

- Host tests validate socket framing, Discover validation, deterministic Offer bytes, malformed/truncated/oversized frames, duplicate traffic, deadlines, and cleanup.
- A strict-QEMU run verifies queue activation, captured and validated DHCP Discover, RX completion, DHCP Offer acceptance, and expected lease address without requiring a bound lease.
- Host model tests cover RX ring/descriptor success, wrap, duplicate/invalid IDs, over-capacity used length, and no buffer reclamation on failure.
- `make host-check`, `make phase2-product-check`, the focused QEMU RX/DHCP check, and `git diff --check` pass.
- The product manifest remains byte-identical and the normal product ELF has no new networking, DMA, or virtio symbols.

## Calls left to implementation

Use the project's existing one-page zeroed DMA allocations and queue size limit. Prefer the existing DHCP client state machine when its client start/input APIs can be integrated without creating a second protocol implementation. If its timed output is not practical in this isolated exchange, use the existing stateless DHCP parser and clearly mark the test as parser-level Offer acceptance rather than lease acquisition. No product behavior changes are authorized by this spec.
