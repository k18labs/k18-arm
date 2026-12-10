# SPDX-License-Identifier: Apache-2.0
# Modified by K18 ARM contributors in 2026.
"""Host checks for the controlled DHCP/HTTPS test harness."""

import argparse
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from tools import qemu_product_dhcp_smoke as smoke
from test_kernel_elf import RX_LOAD, elf_fixture, with_fields


class LeaseHarnessTests(unittest.TestCase):
    def test_optional_product_diagnostic_symbol_may_be_absent(self):
        def missing(_kernel, symbol):
            raise RuntimeError(f"expected one {symbol} symbol, found 0")

        self.assertIsNone(smoke._optional_elf_symbol(missing, None, "debug_record"))
        self.assertEqual(
            smoke._optional_elf_symbol(lambda _kernel, _symbol: 0x1234, None, "present"),
            0x1234,
        )

    def test_concurrent_mode_starts_with_pair_and_waits_for_renewal(self):
        class Events:
            def __init__(self):
                self.waited = []

            def wait(self, name, timeout):
                self.waited.append((name, timeout))

            def check(self):
                return None

        events = Events()
        peer = SimpleNamespace(
            lease=(12, 4, 8), acquired_at=time.monotonic(), scenario="renew", events=events,
        )

        def pair(*_args, before_second=None, **_kwargs):
            before_second()

        with patch.object(smoke, "wait_for_https"), \
                patch.object(smoke.concurrent_clients, "run_overlapping_pair", side_effect=pair) as run_pair, \
                patch.object(smoke.time, "sleep"), \
                patch.object(smoke.ssl, "create_default_context",
                             side_effect=AssertionError("single-client preflight ran")):
            smoke._exercise(None, peer, b"ca", None, None, 1, 2, concurrent=True)

        run_pair.assert_called_once()
        self.assertEqual([name for name, _ in events.waited], [
            "renew request", "DHCP server ARP request", "renew request",
        ])

    @staticmethod
    def _smp_fixture(cpu_count):
        state = bytearray(smoke.SMP_STATE_BYTES)
        struct.pack_into("<Q4I", state, 0, smoke.SMP_MAGIC,
                         smoke.SMP_VERSION, 0, cpu_count, 0)
        mappings = []
        for slot in range(cpu_count):
            row = smoke.SMP_HEADER_BYTES + slot * smoke.SMP_CPU_BYTES
            kernel_pa = 0x200000 + slot * 0x20000
            exception_pa = kernel_pa + 0x10000
            kernel_alias = smoke.SMP_KERNEL_GUARD + smoke.PAGE_BYTES + slot * smoke.SMP_CPU_SLOT_BYTES
            exception_alias = smoke.SMP_EXCEPTION_GUARD + smoke.PAGE_BYTES + slot * smoke.SMP_CPU_SLOT_BYTES
            struct.pack_into("<10Q", state, row, slot, smoke.SMP_CPU_PREPARED,
                             kernel_pa, smoke.SMP_KERNEL_STACK_BYTES,
                             exception_pa, smoke.SMP_EXCEPTION_STACK_BYTES,
                             kernel_alias, kernel_alias + smoke.SMP_KERNEL_STACK_BYTES,
                             exception_alias, exception_alias + smoke.SMP_EXCEPTION_STACK_BYTES)
            struct.pack_into("<I", state, row + 92,
                             smoke.SMP_CPU_FLAG_BOOT if slot == 0 else 0)
            for alias, physical, size in (
                (kernel_alias, kernel_pa, smoke.SMP_KERNEL_STACK_BYTES),
                (exception_alias, exception_pa, smoke.SMP_EXCEPTION_STACK_BYTES),
            ):
                for offset in range(0, size, smoke.PAGE_BYTES):
                    mappings.append({"va": physical + offset, "pa": physical + offset,
                                     "memory_type": "normal", "permission": "rw",
                                     "executable": False})
                    mappings.append({"va": alias + offset, "pa": physical + offset,
                                     "memory_type": "normal", "permission": "rw",
                                     "executable": False})
        mmu = bytearray(smoke.MMU_OUT_BYTES)
        struct.pack_into("<QIIQ", mmu, 0, smoke.MMU_MAGIC, smoke.MMU_VERSION, 0, 0x1000)
        struct.pack_into("<II", mmu, 44, 40, 10)
        struct.pack_into("<I", mmu, 52, len(mappings))
        struct.pack_into("<4Q", mmu, 56, smoke.SMP_KERNEL_GUARD,
                         smoke.SMP_EXCEPTION_GUARD, smoke.PAGE_BYTES, smoke.PAGE_BYTES)
        return state, mmu, mappings

    def test_smp_audit_accepts_one_two_and_eight_parked_cpu_maps(self):
        for count in (1, 2, 8):
            with self.subTest(count=count):
                state, mmu, mappings = self._smp_fixture(count)
                result = smoke.audit_smp_stack_mappings(state, mmu, mappings)
                self.assertEqual(result["cpu_count"], count)
                self.assertEqual(result["stack_alias_pages"], count * 17)

    def test_smp_audit_rejects_stack_alias_and_guard_hole_regressions(self):
        state, mmu, mappings = self._smp_fixture(2)
        mappings[0]["executable"] = True
        with self.assertRaisesRegex(ValueError, "Normal RW/XN"):
            smoke.audit_smp_stack_mappings(state, mmu, mappings)
        state, mmu, mappings = self._smp_fixture(1)
        mappings.append({"va": smoke.SMP_KERNEL_GUARD, "pa": 0x9000,
                         "memory_type": "normal", "permission": "rw",
                         "executable": False})
        with self.assertRaisesRegex(ValueError, "guard or unused"):
            smoke.audit_smp_stack_mappings(state, mmu, mappings)
        state, mmu, mappings = self._smp_fixture(1)
        mappings.append({"va": smoke.SMP_KERNEL_GUARD + smoke.SMP_CPU_SLOT_BYTES,
                         "pa": 0x9000, "memory_type": "normal", "permission": "rw",
                         "executable": False})
        with self.assertRaisesRegex(ValueError, "guard or unused"):
            smoke.audit_smp_stack_mappings(state, mmu, mappings)
        state, mmu, mappings = self._smp_fixture(1)
        mappings = [mapping for mapping in mappings
                    if mapping["va"] != 0x200000]
        struct.pack_into("<I", mmu, 52, len(mappings))
        with self.assertRaisesRegex(ValueError, "identity mapping"):
            smoke.audit_smp_stack_mappings(state, mmu, mappings)

    def test_smp_audit_checks_requested_count_and_complete_mapping_count(self):
        state, mmu, mappings = self._smp_fixture(2)
        with self.assertRaisesRegex(ValueError, "requested QEMU topology"):
            smoke.audit_smp_stack_mappings(state, mmu, mappings, expected_cpu_count=1)
        struct.pack_into("<I", mmu, 52, len(mappings) + 1)
        with self.assertRaisesRegex(ValueError, "complete MMU mapping count"):
            smoke.audit_smp_stack_mappings(state, mmu, mappings, expected_cpu_count=2)

    def test_stack_ownership_replays_efi_and_rejects_table_overlap(self):
        state, _, _ = self._smp_fixture(2)
        info = bytearray(128)
        struct.pack_into("<QQ", info, 88, 0x200000, 65536)
        struct.pack_into("<Q", info, 120, 0x210000)
        available = [(0x220000, 0x240000)]
        smoke.audit_stack_ownership(state, {0x180000}, info, available, 40)
        for table in (0x208000, 0x210000, 0x221000, 0x230000):
            with self.subTest(table=table), self.assertRaisesRegex(ValueError, "translation table"):
                smoke.audit_stack_ownership(state, {table}, info, available, 40)
        with self.assertRaisesRegex(ValueError, "EFI-derived allocation"):
            smoke.audit_stack_ownership(state, set(), info, [(0x240000, 0x260000)], 40)
        struct.pack_into("<Q", info, 120, 0x240000)
        with self.assertRaisesRegex(ValueError, "EFI handoff"):
            smoke.audit_stack_ownership(state, set(), info, available, 40)

    def test_live_pc_page_identifies_relocated_executable(self):
        first = with_fields(RX_LOAD, filesz=4096, memsz=4096)
        last = with_fields(RX_LOAD, offset=0x2000, vaddr=0x5000, paddr=0x5000)
        image = elf_fixture(first, last)
        image[0x1000:0x2000] = b"A" * 4096
        image[0x2000:0x2004] = b"K18!"
        with tempfile.TemporaryDirectory() as directory:
            kernel = Path(directory) / "kernel.elf"
            kernel.write_bytes(image)
            layout = smoke.elf.check_kernel_elf(kernel)
            delta = 0x40000000
            for pc, page in ((0x44a0, b"A" * 4096), (0x5000, b"K18!" + bytes(4092))):
                self.assertEqual(smoke.executable_image_delta(kernel, layout, pc + delta, page), delta)
            with self.assertRaisesRegex(ValueError, "uniquely identify"):
                smoke.executable_image_delta(kernel, layout, delta + 0x5004, b"K18!" + bytes(4092))
            image[0x1000:0x2000] = b"K18!" + bytes(4092)
            kernel.write_bytes(image)
            with self.assertRaisesRegex(ValueError, "uniquely identify"):
                smoke.executable_image_delta(kernel, layout, delta + 0x5000, b"K18!" + bytes(4092))

    def test_smp_cli_cpu_count_is_bounded(self):
        for count in ("1", "2", "8"):
            self.assertEqual(smoke.smp_cpu_count(count), int(count))
        for count in ("0", "9", "1.5", "two"):
            with self.subTest(count=count), self.assertRaises(argparse.ArgumentTypeError):
                smoke.smp_cpu_count(count)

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
