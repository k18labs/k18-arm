# SPDX-License-Identifier: Apache-2.0
"""Host checks for the controlled DHCP/HTTPS test harness."""

from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from tools import qemu_product_dhcp_smoke as smoke


class LeaseHarnessTests(unittest.TestCase):
    def test_lease_requires_ordered_timers_with_a_pre_cutoff_rebind_window(self):
        self.assertEqual(smoke.parse_lease("12,3,8"), (12, 3, 8))
        for value in ("12,3", "12,3.5,8", "12,8,3", "12,3,11", "12,0,8",
                      "4294967296,1,2", "12,-1,3", "12,3,13"):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "lease"):
                smoke.parse_lease(value)

    def test_startup_failure_surfaces_the_guest_diagnostic(self):
        with subprocess.Popen(
            [sys.executable, "-c", "print('K18 ARM product DHCP init failed')"],
            stdout=subprocess.PIPE,
        ) as process:
            with self.assertRaisesRegex(RuntimeError, "DHCP init failed"):
                smoke.wait_for_https(process, 1)

    def test_stalled_startup_reports_missing_lease_and_https_and_times_out(self):
        with subprocess.Popen([sys.executable, "-c", "import time; time.sleep(5)"],
                              stdout=subprocess.PIPE) as process:
            try:
                start = time.monotonic()
                with self.assertRaisesRegex(RuntimeError, "DHCP lease pass.*HTTPS listening"):
                    smoke.wait_for_https(process, 0.1)
                self.assertLess(time.monotonic() - start, 2)
            finally:
                process.terminate()

    def test_missing_wire_event_is_a_bounded_failure(self):
        for event in ("renew request", "rebind request"):
            with self.subTest(event=event):
                events = smoke.PeerEvents()
                start = time.monotonic()
                with self.assertRaisesRegex(RuntimeError, f"missing {event}"):
                    events.wait(event, timeout=0.02)
                self.assertLess(time.monotonic() - start, 2)

    def test_wire_observations_can_precede_their_waiter(self):
        events = smoke.PeerEvents()
        events.record("renew request")
        events.wait("renew request", timeout=0.02)

    def test_marker_delayed_until_actual_expiry_cannot_pass_cutoff(self):
        script = "import time; time.sleep(0.6); print('K18 ARM HTTPS product failure')"
        with subprocess.Popen([sys.executable, "-c", script], stdout=subprocess.PIPE) as process:
            try:
                start = time.monotonic()
                with self.assertRaisesRegex(RuntimeError, "missed lease cutoff window"):
                    smoke.wait_for_cutoff(process, (start + 0.1, start + 0.3))
            finally:
                process.terminate()

    def test_wire_guard_rejects_tcp_before_a_terminal_marker(self):
        peer = smoke.wire.WirePeer(None, None, smoke.PeerEvents(), (12, 4, 8), "expiry")
        peer.cutoff_window = (time.monotonic() - 0.2, time.monotonic() - 0.1)
        frame = bytes.fromhex(
            "0200000000015254001234560800450000280000000040060000c000020fc000020101bbffff"
        ) + bytes(16)
        with self.assertRaisesRegex(RuntimeError, "stale-IP TCP at the lease cutoff"):
            peer.guest_frame(frame)

    def test_guest_ticks_distinguish_cutoff_from_actual_expiry(self):
        runtime = bytearray(928)
        struct.pack_into("<Q", runtime, 48, 1_000_000)
        struct.pack_into("<Q", runtime, 472, 22_000_000)
        struct.pack_into("<Q", runtime, 488, 10_000_000)
        smoke.check_guest_cutoff(runtime, 21_000_000, 12)
        with self.assertRaisesRegex(RuntimeError, "guest timer missed lease cutoff"):
            smoke.check_guest_cutoff(runtime, 22_000_000, 12)

    def test_stale_socket_probe_catches_a_response_after_nominal_expiry(self):
        client, server = socket.socketpair()
        with client, server:
            def send_after_expiry():
                server.recv(4096)
                time.sleep(1.05)
                server.sendall(b"late")

            worker = threading.Thread(target=send_after_expiry, daemon=True)
            worker.start()
            try:
                with self.assertRaisesRegex(RuntimeError, "replied or closed TLS"):
                    smoke.probe_stale_connection(client, time.monotonic())
            finally:
                # Release the regression peer promptly if the probe failed
                # before sending its request.
                client.shutdown(socket.SHUT_WR)
                worker.join(timeout=2)

    def test_second_smoke_build_cannot_replace_first_guests_pinned_elf_pair(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            output = root / "build/phase2/https-local/image"
            output.mkdir(parents=True)
            regular_efi = output / "BOOTAA64.EFI"
            regular_elf = output / "KERNEL.ELF"
            regular_efi.write_bytes(b"configured EFI")
            regular_elf.write_bytes(b"configured ELF")
            (root / "src/arm64").mkdir(parents=True)
            (root / "tools").mkdir()
            (root / "tools/build_arm_https_product.py").write_text(
                "from pathlib import Path\n"
                "import sys\n"
                "out = Path('build/phase2/https-local/image')\n"
                "out.mkdir(parents=True)\n"
                "ca = Path(sys.argv[sys.argv.index('--ca-file') + 1]).read_bytes()\n"
                "(out / 'BOOTAA64.EFI').write_bytes(b'EFI' + ca)\n"
                "(out / 'KERNEL.ELF').write_bytes(b'ELF' + ca)\n",
                encoding="utf-8",
            )

            def shared_build(site, chain, key, ca, *_):
                regular_efi.write_bytes(b"EFI" + ca.read_bytes())
                regular_elf.write_bytes(b"ELF" + ca.read_bytes())
                return output

            with patch.object(smoke.https, "ROOT", root), patch(
                "tools.build_arm_https_product.build", side_effect=shared_build,
            ):
                with smoke.https.product_fixture("openssl") as first:
                    ca = first[2].read_bytes()
                    self.assertEqual(regular_efi.read_bytes(), b"configured EFI")
                    self.assertEqual(regular_elf.read_bytes(), b"configured ELF")
                    with smoke.https.product_fixture("openssl") as second:
                        self.assertEqual(first[0].read_bytes(), b"EFI" + ca)
                        self.assertEqual(first[1].read_bytes(), b"ELF" + ca)
                        self.assertEqual(second[0].read_bytes(), b"EFI" + second[2].read_bytes())
                        self.assertEqual(second[1].read_bytes(), b"ELF" + second[2].read_bytes())


if __name__ == "__main__":
    unittest.main()
