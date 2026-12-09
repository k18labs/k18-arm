# SPDX-License-Identifier: Apache-2.0
"""Tests for the isolated strict QEMU DHCP exchange."""

from pathlib import Path
import socket
import struct
import sys
import time
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import qemu_virtio_hw_probe_smoke as smoke

DISCOVER = (
    bytes.fromhex("ffffffffffff 02005e005301 0800"
                  "4500 011f 0000 0000 4011 79cf 00000000 ffffffff"
                  "0044 0043 010b 5bba")
    + bytes.fromhex("01010600 4b313801 0000 8000")
    + bytes(16) + bytes.fromhex("02005e005301") + bytes(202)
    + bytes.fromhex("63825363 350101 3d070102005e005301 370401030633 ff")
)
OFFER = (
    bytes.fromhex("ffffffffffff 02005e005302 0800"
                  "4500 0128 0000 0000 4011 6dc4 0a000202 ffffffff"
                  "0043 0044 0114 1281")
    + bytes.fromhex("02010600 4b313801 0000 8000 00000000 0a00020f")
    + bytes(8) + bytes.fromhex("02005e005301") + bytes(202)
    + bytes.fromhex("63825363 350102 36040a000202 0104ffffff00"
                    "03040a000202 330400000e10 ff")
)
REQUEST = (
    bytes.fromhex("ffffffffffff 02005e005301 0800"
                  "4500 012b 0000 0000 4011 79c3 00000000 ffffffff"
                  "0044 0043 0117 4022")
    + DISCOVER[42:284] + bytes.fromhex("03 32040a00020f 36040a000202") + DISCOVER[285:]
)
ACK = OFFER[:40] + bytes.fromhex("0f81") + OFFER[42:284] + bytes([5]) + OFFER[285:]
SERIAL_MARKERS = (
    b"K18 ARM UEFI entry",
    b"K18 ARM kernel SHA-256 pin verified",
    b"K18 ARM kernel ELF loaded",
    b"K18 ARM diagnostic UART ready",
    b"K18 ARM virtio TX completion pass",
    b"K18 ARM virtio RX completion pass",
    b"K18 ARM virtio DHCP offer pass",
    b"K18 ARM virtio TX reuse completion pass",
    b"K18 ARM virtio RX reuse completion pass",
    b"K18 ARM virtio DHCP lease pass",
    b"K18 ARM virtio DRIVER_OK pass",
)


def record(frame):
    return struct.pack("!I", len(frame)) + frame


class FragmentedSocket:
    """Deliver each receive and send in small fragments."""

    def __init__(self, incoming):
        self.incoming = incoming
        self.sent = bytearray()

    def settimeout(self, timeout):
        if timeout <= 0:
            raise AssertionError("socket timeout must be positive")

    def recv(self, size):
        part = self.incoming[:min(size, 3)]
        self.incoming = self.incoming[len(part):]
        return part

    def send(self, data):
        part = data[:2]
        self.sent.extend(part)
        return len(part)


class VirtioHardwareProbeSmokeTests(unittest.TestCase):
    def test_fragmented_exchange_returns_the_exact_offer_and_ack(self):
        stream = FragmentedSocket(record(DISCOVER) + record(REQUEST))
        smoke.exchange(stream, time.monotonic() + 2)
        self.assertEqual(stream.sent, record(OFFER) + record(ACK))

    def test_malformed_discover_does_not_get_a_reply(self):
        for field, offset in (("MAC", 6), ("EtherType", 12), ("IP version", 14),
                              ("IP length", 17), ("IP protocol", 23),
                              ("UDP port", 35), ("UDP length", 39),
                              ("BOOTP op", 42), ("hardware type", 43),
                              ("hardware length", 44), ("XID", 46), ("chaddr", 70),
                              ("DHCP message", 284)):
            with self.subTest(field=field):
                changed = bytearray(DISCOVER)
                changed[offset] ^= 1
                stream = FragmentedSocket(record(changed))
                with self.assertRaisesRegex(RuntimeError, "Discover"):
                    smoke.exchange(stream, time.monotonic() + 2)
                self.assertEqual(stream.sent, b"")

    def test_bad_socket_record_is_rejected(self):
        for data, error in ((b"", "truncated"), (b"\x00", "truncated"),
                            (record(DISCOVER)[:-1], "truncated"),
                            (bytes(4), "frame length"),
                            (struct.pack("!I", 1515), "frame length")):
            with self.subTest(data=data[:8]), self.assertRaisesRegex(RuntimeError, error):
                smoke.exchange(FragmentedSocket(data), time.monotonic() + 2)

    def test_any_bytes_after_the_request_are_rejected(self):
        for extra in (record(DISCOVER), record(OFFER), b"\x00"):
            with self.subTest(extra=extra[:8]), self.assertRaisesRegex(RuntimeError, "extra"):
                smoke.exchange(FragmentedSocket(record(DISCOVER) + record(REQUEST) + extra),
                               time.monotonic() + 2)

    def test_malformed_request_does_not_get_an_ack(self):
        for field, offset in (("XID", 46), ("client MAC", 70),
                              ("message type", 284), ("offered IP", 290), ("server ID", 296)):
            with self.subTest(field=field):
                changed = bytearray(REQUEST)
                changed[offset] ^= 1
                changed[40:42] = bytes(2)
                checksum = smoke.checksum(changed[26:34] + bytes((0, 17)) + changed[38:])
                struct.pack_into("!H", changed, 40, checksum or 0xffff)
                stream = FragmentedSocket(record(DISCOVER) + record(changed))
                with self.assertRaisesRegex(RuntimeError, "Request"):
                    smoke.exchange(stream, time.monotonic() + 2)
                self.assertEqual(stream.sent, record(OFFER))

    def test_request_timeout_after_offer(self):
        left, right = socket.socketpair()
        with left, right:
            left.sendall(record(DISCOVER))
            with self.assertRaisesRegex(RuntimeError, "timed out"):
                smoke.exchange(right, time.monotonic() + 0.05)
            self.assertEqual(left.recv(len(record(OFFER))), record(OFFER))

    def test_offer_out_of_order_does_not_get_a_reply(self):
        stream = FragmentedSocket(record(OFFER))
        with self.assertRaisesRegex(RuntimeError, "Discover"):
            smoke.exchange(stream, time.monotonic() + 2)
        self.assertEqual(stream.sent, b"")

    def test_stalled_peer_hits_the_deadline(self):
        left, right = socket.socketpair()
        with left, right:
            left.sendall(b"\x00")
            with self.assertRaisesRegex(RuntimeError, "timed out"):
                smoke.exchange(right, time.monotonic() + 0.05)

    def test_run_uses_loopback_and_requires_guest_and_peer_evidence(self):
        port = None

        def boot(*args, expected_markers, forbidden_markers, extra_qemu_args):
            nonlocal port
            self.assertEqual(expected_markers, SERIAL_MARKERS)
            self.assertIn(b"K18 ARM virtio probe RX failed", forbidden_markers)
            self.assertEqual(extra_qemu_args[:3], (
                "-global", "virtio-mmio.force-legacy=off", "-netdev",
            ))
            prefix = "socket,id=net0,connect=127.0.0.1:"
            self.assertTrue(extra_qemu_args[3].startswith(prefix))
            self.assertEqual(extra_qemu_args[4:], ("-device", "virtio-net-device,netdev=net0"))
            port = int(extra_qemu_args[3][len(prefix):])
            with socket.create_connection(("127.0.0.1", port), timeout=2) as conn:
                conn.sendall(record(DISCOVER))
                with conn.makefile("rb") as reader:
                    self.assertEqual(reader.read(len(record(OFFER))), record(OFFER))
                    conn.sendall(record(REQUEST))
                    self.assertEqual(reader.read(len(record(ACK))), record(ACK))
            return b"boot"

        with mock.patch.object(smoke.harness, "boot", side_effect=boot):
            self.assertTrue(smoke.run(*self.run_args()).startswith(b"boot"))
        with socket.socket() as sock:
            self.assertNotEqual(sock.connect_ex(("127.0.0.1", port)), 0)

    def test_runner_closes_listener_when_qemu_cannot_start(self):
        port = None

        def boot(*args, extra_qemu_args, **kwargs):
            nonlocal port
            port = int(extra_qemu_args[3].rsplit(":", 1)[1])
            raise OSError("cannot launch QEMU")

        with mock.patch.object(smoke.harness, "boot", side_effect=boot):
            with self.assertRaisesRegex(OSError, "cannot launch QEMU"):
                smoke.run(*self.run_args())
        with socket.socket() as sock:
            self.assertNotEqual(sock.connect_ex(("127.0.0.1", port)), 0)

    @staticmethod
    def run_args():
        return (Path("BOOTAA64.EFI"), Path("KERNEL.ELF"), "strict-qemu",
                Path("strict.fd"), Path("vars.fd"), 1, 2)


if __name__ == "__main__":
    unittest.main()
