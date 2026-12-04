import unittest
import socket
import time
from unittest.mock import patch

from tools.qemu_mmio_map_probe import (
    parse_guest_report, platform_qemu_args, prove_coverage, qmp_command, qmp_connect,
    require_source_el,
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
