# Security policy

This repository follows the [K18Labs organization security policy](https://github.com/k18labs/.github/blob/main/SECURITY.md). The project-specific notes below supplement that shared reporting and disclosure policy.

K18 ARM is an assembly-first AArch64 EFI/kernel project. The source product currently supports validated platform discovery, coherent virtio networking, DHCPv4 acquisition and lease maintenance, and a single-client static HTTPS service on the documented strict-QEMU profile. Physical-board support, stock-AAVMF networking, broad TLS conformance, and a complete production security review remain outside the validated scope. See the [roadmap](docs/roadmap.md) and [architecture](docs/architecture.md) for current scope and limitations.

A valid DHCP NAK or the cutoff one second before expiry disables the network service, wipes mutable HTTPS state, and parks the product. If TX is outstanding, the runtime attempts a bounded device reset and does not reuse the affected DMA buffers. Software cannot prove that a device which ignores reset has stopped transmitting or accessing DMA memory. DHCP and ARP rely on the local network's trust boundary. Deploy the product on a network where DHCP servers and ARP traffic are controlled.

Send security reports privately with the affected revision, observed behavior and impact. Remove credentials and personal data from logs before sharing. [Private vulnerability reporting](https://github.com/k18labs/k18-arm/security/advisories/new)
