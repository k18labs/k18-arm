<!-- SPDX-License-Identifier: Apache-2.0 -->
# Strict QEMU live network recovery check

Run `make phase2-network-recovery-check` with the source-built strict firmware and
QEMU profile, IPv4 TAP support, and Linux user and network namespaces. The
runner builds private HTTPS credentials and a packed site. Three vCPUs give
CPU0 two HTTPS workers.

The runner first verifies a TLS 1.3 GET and orderly TCP close on the original
DHCP address, `192.0.2.15`. It then arms its controlled DHCP peer and writes
the value `1` to the guest test request word. QEMU's MMIO trace must show the
virtio STATUS reset and a subsequent status poll before DRIVER_OK. The guest
must send a new DHCP DISCOVER with a different nonzero transaction ID and
select the replacement address, `192.0.2.16`.

While withholding its matching ACK, the peer lets the runner inspect the closed
admission gate, both workers' pause acknowledgements, the new queue generation,
and disjoint DMA records and pages. It sends a stale-XID ACK and checks that
the guest processes it while keeping the lease empty and admission closed.
After receiving the matching ACK, the guest must reopen admission with both
workers on the new generation and serve a new certificate- and hostname-verified
TLS 1.3 GET on the replacement address. The runner checks that all eight
original DMA records remain present after the request.

## Guest fixture contract

The runner derives a disposable manifest with `K18_NET_RECOVERY_TEST=1`
from the HTTPS fixture's product-policy-checked manifest. The test define
enables `k18_net_recovery_test_request`, an aligned, initially zeroed 32-bit
word in the test kernel. QMP identifies the loaded kernel by matching CPU0's
executable page against the fixture ELF and resolves the word using its ELF
symbol. The private QEMU GDB socket writes exactly one request while the VM
is paused. CPU0 clears the word and dispatches the normal recovery path at
a service-turn boundary. The harness reads back the cleared word and checks
the virtio trace independently of guest logging.

This gate exercises the source preview in strict QEMU. Physical-board
validation remains a separate release gate.
