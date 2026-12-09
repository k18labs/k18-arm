<!-- SPDX-License-Identifier: Apache-2.0 -->
# Strict QEMU TCP integration check

`tools/qemu_tcp_service_smoke.py` is a finite-deadline host-forwarding harness
for a test-only image that runs the DHCP-bound network service and echoes TCP
application bytes. It requires the normal boot markers, the product DHCP lease
marker, then `K18 ARM test TCP echo ready`. It connects twice through QEMU
user-mode networking, sends a binary payload on each connection, and verifies
the exact echo. The test image must print `K18 ARM test TCP echo failed` when
its loop encounters an unrecoverable error.

The current `arm-product.json` image does not link `net_service.S` or a TCP
event loop, so the harness is groundwork and does not yet run against that
image. The next integration step is a separate test manifest/kernel entry that
initializes the service only after DHCP lease binding, services
`k18_net_service_step` from the product clock, and echoes bytes returned by
`k18_net_service_receive` using `k18_net_service_send`. Keep that echo adapter
and its ready/failure markers test-only; do not add them to the product
manifest. Then run the harness with the test image artifacts and strict QEMU
firmware.
