# SPDX-License-Identifier: Apache-2.0
import unittest
import socket
import subprocess
import time
from unittest.mock import patch

from tools.qemu_mmio_map_probe import (
    parse_guest_report, platform_qemu_args, prove_coverage, qmp_command, qmp_connect,
    range_has_type_coverage, render_report, require_source_el, strict_profile_decision,
    require_expected_live_status, qemu_version,
)


def report_bytes(*descriptors, map_bytes=None, initial_el=1):
    if map_bytes is None:
        map_bytes = len(descriptors) * 64
    header = (f"K18MAP1 fdt=0x{0x1000:016x} fdt_bytes=0x{0x100:016x} "
              f"map=0x{0x2000:016x} map_bytes=0x{map_bytes:016x} "
              f"stride=0x{64:016x} version=0x{1:016x} fdt_source=0x{1:016x} "
              f"initial_el=0x{initial_el:016x}\n")
    rows = "".join(f"D 0x{a:016x} 0x{b:016x} 0x{t:016x}\n" for a, b, t in descriptors)
    return (header + rows).encode()


def report(*descriptors, map_bytes=None, initial_el=1):
    return parse_guest_report(report_bytes(*descriptors, map_bytes=map_bytes,
                                           initial_el=initial_el))


class ProbeReportTests(unittest.TestCase):
    def test_qemu_version_rejects_failed_or_empty_output(self):
        with patch("tools.qemu_mmio_map_probe.subprocess.run",
                   return_value=subprocess.CompletedProcess([], 1, stdout="", stderr="failed")):
            with self.assertRaisesRegex(RuntimeError, "QEMU --version failed with exit code 1"):
                qemu_version("qemu-wrapper")
        with patch("tools.qemu_mmio_map_probe.subprocess.run",
                   return_value=subprocess.CompletedProcess([], 0, stdout=" \n", stderr="")):
            with self.assertRaisesRegex(RuntimeError, "QEMU --version returned no version text"):
                qemu_version("qemu-wrapper")

    @staticmethod
    def rendered_result(*, stock=False, approved=True):
        proof_status = "approved" if approved else "blocked"
        ranges = (("pl011", 0x09000000, 0x1000),
                  ("virtio-mmio", 0x0a000000, 0x1000))
        proofs = [{"name": name, "base": base, "size": size,
                   "rounded": [hex(base), hex(base + size)], "status": proof_status,
                   "descriptors": ([{"start": hex(base), "end": hex(base + size), "type": 11}]
                                   if approved else [])}
                  for name, base, size in ranges]
        return {
            "qemu": "QEMU test", "qemu_binary_sha256": "q" * 64,
            "aavmf_package_version": "firmware-test", "aavmf_code_sha256": "c" * 64,
            "aavmf_vars_template_sha256": "v" * 64, "uefi_serial_version": "UEFI firmware test",
            "requested_source_el": 1, "source_el": 1, "virtio_net": True,
            "guest_report_header": "K18MAP1 fixture", "fdt_source": (
                "QEMU RAM base (guest validated; boot_info FDT unavailable)" if stock else "boot_info"),
            "fdt_address": "0x40000000", "fdt_totalsize": 4096, "fdt_bytes": 4096,
            "fdt_within_project_256k_limit": True, "fdt_copy_type2_covered": not stock,
            "fdt_nodes": 2, "fdt_properties": 3, "fdt_header_hex": "d00dfeed",
            "fdt_sha256": "f" * 64,
            "dumpdtb": {"bytes": 4096, "nodes": 2, "properties": 3, "sha256": "d" * 64,
                        "device_ranges_equal_live": True},
            "ranges": [{"name": name, "base": base, "size": size}
                       for name, base, size in ranges],
            "proofs": proofs, "efi_descriptors": [], "ram": [],
        }

    def test_type9_coverage_requires_contiguous_full_interval(self):
        rows = [{"start": 0x4000, "end": 0x5000, "type": 9},
                {"start": 0x5000, "end": 0x6000, "type": 9},
                {"start": 0x6000, "end": 0x7000, "type": 7}]
        self.assertTrue(range_has_type_coverage(rows, 0x4800, 0x5800, 9))
        self.assertFalse(range_has_type_coverage(rows, 0x4800, 0x6800, 9))

    def test_strict_profile_success_is_status_zero(self):
        result = self.rendered_result()
        self.assertEqual(strict_profile_decision(result)[0], 0)
        require_expected_live_status(result, 0)
        with self.assertRaisesRegex(RuntimeError, "differs"):
            require_expected_live_status(result, 3)
        text = render_report(result)
        self.assertIn("Derived K18 platform status: **0**", text)
        self.assertIn("validates the original UEFI configuration-table source as ACPI Reclaim Memory (type 9)", text)
        self.assertIn("QMP validates the copy's bytes; it cannot independently recover the original table pointer", text)
        self.assertNotIn("Status 3 (`FDT_MISSING`)", text)
        self.assertNotIn("No PL011 or virtio-MMIO page-rounded interval has full", text)

    def test_missing_device_proof_cannot_be_strict_profile_success(self):
        result = self.rendered_result()
        result["proofs"].pop()
        self.assertEqual(strict_profile_decision(result)[0], 7)

    def test_stock_profile_is_status_three_even_if_host_can_read_fdt(self):
        result = self.rendered_result(stock=True, approved=True)
        self.assertEqual(strict_profile_decision(result)[0], 3)
        require_expected_live_status(result, 3)
        with self.assertRaisesRegex(RuntimeError, "differs"):
            require_expected_live_status(result, 0)
        text = render_report(result)
        self.assertIn("Derived K18 platform status: **3**", text)
        self.assertIn("corresponds to status 3 (`FDT_MISSING`)", text)
        self.assertIn("does not authorize device access", text)

    def test_loader_data_copy_can_be_status_zero_after_source_validation(self):
        result = self.rendered_result()
        result["fdt_copy_type2_covered"] = True
        self.assertEqual(strict_profile_decision(result)[0], 0)
        self.assertIn("EFI Loader Data (type 2): `True`", render_report(result))

    def test_platform_arguments_cover_el_profiles_and_optional_net_transport(self):
        self.assertEqual(platform_qemu_args(source_el=1, virtio_net=True),
                         ["-machine", "virt", "-cpu", "cortex-a72", "-netdev",
                          "user,id=net0", "-device", "virtio-net-device,netdev=net0"])
        self.assertEqual(platform_qemu_args(source_el=2, virtio_net=False),
                         ["-machine", "virt,virtualization=on", "-cpu", "cortex-a72"])
        with self.assertRaises(ValueError):
            platform_qemu_args(source_el=3, virtio_net=False)

    def test_guest_observed_source_el_must_match_requested_profile(self):
        guest_report = report((0x40000000, 0x40001000, 7), initial_el=2)
        self.assertEqual(guest_report["initial_el"], 2)
        self.assertEqual(require_source_el(guest_report, requested=2), 2)
        with self.assertRaisesRegex(ValueError, "source EL"):
            require_source_el(guest_report, requested=1)
        with self.assertRaisesRegex(ValueError, "initial EL"):
            parse_guest_report(report_bytes(initial_el=0))

    def test_valid_full_page_mmio_coverage_and_ram_ranges(self):
        parsed = report((0x9000000, 0x9001000, 11), (0x40000000, 0x50000000, 7), (0xa000000, 0xa0001000, 11))
        result = prove_coverage([("pl011", 0x9000000, 0x1000), ("virtio", 0xa000000, 0x100)], parsed)
        self.assertEqual(result[0]["descriptor_type"], 11)
        self.assertEqual(result[0]["rounded"], (0x9000000, 0x9001000))

    def test_partial_page_descriptor_fails(self):
        parsed = report((0x9000000, 0x9001000, 11))
        with self.assertRaisesRegex(ValueError, "full MMIO descriptor coverage"):
            prove_coverage([("uart", 0x9000ff0, 0x20)], parsed)

    def test_ram_overlap_fails(self):
        parsed = report((0x9000000, 0x9001000, 11), (0x9000000, 0x9010000, 7))
        with self.assertRaisesRegex(ValueError, "overlaps RAM"):
            prove_coverage([("uart", 0x9000000, 0x100)], parsed)

    def test_wrong_descriptor_type_fails_closed(self):
        parsed = report((0x9000000, 0x9001000, 0))
        with self.assertRaisesRegex(ValueError, "MemoryMappedIO"):
            prove_coverage([("uart", 0x9000000, 0x100)], parsed)

    def test_overflow_and_duplicate_ranges_rejected(self):
        with self.assertRaises(ValueError):
            prove_coverage([("uart", 0xfffffffffffff000, 0x2000)], {"descriptors": [], "ram": []})
        parsed = {"descriptors": [{"start": 0x9000000, "end": 0x9001000, "type": 11}] * 2, "ram": []}
        with self.assertRaisesRegex(ValueError, "duplicate"):
            prove_coverage([], parsed)

    def test_missing_field_and_oversized_report_rejected(self):
        with self.assertRaisesRegex(ValueError, "missing report fields"):
            parse_guest_report(b"K18MAP1 fdt=0x0000000000001000\n")
        with self.assertRaisesRegex(ValueError, "output limit"):
            parse_guest_report(b"x" * 65537)

    def test_early_qemu_exit_is_failure(self):
        from tools.qemu_mmio_map_probe import require_guest_report
        with self.assertRaisesRegex(RuntimeError, "exited"):
            require_guest_report(b"", returncode=1)


class FakeSocket:
    def __init__(self, replies=(), *, stall=False):
        self.replies = [bytearray(reply) for reply in replies]
        self.stall = stall
        self.timeouts = []
        self.sent = []
        self.connected = None

    def settimeout(self, value):
        self.timeouts.append(value)

    def connect(self, address):
        self.connected = address

    def sendall(self, value):
        self.sent.append(value)

    def recv(self, size):
        if self.replies:
            chunk = self.replies[0]
            result = bytes(chunk[:size])
            del chunk[:size]
            if not chunk:
                self.replies.pop(0)
            return result
        if self.stall:
            timeout = self.timeouts[-1]
            time.sleep(min(timeout + 0.01, 0.05))
            raise socket.timeout("fake timeout")
        return b""


class QmpDeadlineTests(unittest.TestCase):
    def test_qmp_socket_timeouts_decrease_against_one_shared_deadline(self):
        fake = FakeSocket([
            b'{"QMP":{}}\r\n',
            b'{"return":{},"id":0}\r\n',
            b'{"return":{},"id":7}\r\n',
        ])
        # Advance monotonic time by one second at each deadline check. Every
        # socket timeout must use the original deadline, not a fresh budget.
        with patch("tools.qemu_mmio_map_probe.time.monotonic", side_effect=range(5)):
            self.assertEqual(qmp_command(fake, 7, "stop", deadline=10), {})

        self.assertEqual(fake.timeouts, [10, 9, 8, 7, 6])

    def test_qmp_greeting_timeout_uses_shared_deadline(self):
        fake = FakeSocket(stall=True)
        with self.assertRaisesRegex(RuntimeError, "QMP read failed or timed out"):
            qmp_command(fake, 1, "stop", deadline=time.monotonic() + 0.02)
        self.assertEqual(fake.sent, [])
        self.assertEqual(len(fake.timeouts), 1)
        self.assertLessEqual(fake.timeouts[0], 0.02)

    def test_qmp_timeout_uses_socket_deadline(self):
        fake = FakeSocket([b'{"QMP":{}}\r\n'], stall=True)
        with self.assertRaisesRegex(RuntimeError, "QMP read failed or timed out"):
            qmp_command(fake, 1, "stop", deadline=time.monotonic() + 0.02)
        self.assertGreaterEqual(len(fake.timeouts), 2)
        self.assertLessEqual(fake.timeouts[0], 0.02)

    def test_qmp_command_reply_timeout_uses_shared_deadline(self):
        fake = FakeSocket([b'{"QMP":{}}\r\n', b'{"return":{},"id":0}\r\n'], stall=True)
        with self.assertRaisesRegex(RuntimeError, "QMP read failed or timed out"):
            qmp_command(fake, 7, "human-monitor-command", deadline=time.monotonic() + 0.02)
        self.assertEqual(len(fake.sent), 2)
        self.assertIn(b'"id":0', fake.sent[0])
        self.assertIn(b'"id":7', fake.sent[1])
        self.assertEqual(len(fake.timeouts), 5)
        self.assertLessEqual(max(fake.timeouts), 0.02)

    def test_oversized_qmp_line_is_rejected(self):
        fake = FakeSocket([b"x" * 65537])
        with self.assertRaisesRegex(RuntimeError, "response line exceeds size limit"):
            qmp_command(fake, 1, "stop", deadline=time.monotonic() + 1)

    def test_qmp_connect_sets_remaining_deadline(self):
        fake = FakeSocket()
        qmp_connect(fake, "qmp.sock", time.monotonic() + 1)
        self.assertEqual(fake.connected, "qmp.sock")
        self.assertGreater(fake.timeouts[0], 0)
        self.assertLessEqual(fake.timeouts[0], 1)


if __name__ == "__main__":
    unittest.main()
