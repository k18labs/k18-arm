# SPDX-License-Identifier: Apache-2.0
"""Host tests for the controlled IPv6 HTTPS acceptance peer."""

from ipaddress import IPv6Address
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest

from tools import qemu_ipv6_https_smoke as smoke


def guest_synack(source, destination, client_port):
    tcp = struct.pack("!HHIIBBHHH", 443, client_port, 1, 2, 0x50, 0x12, 8192, 0, 0)
    checksum = smoke.upper_checksum(source, destination, smoke.TCP, tcp)
    tcp = tcp[:16] + struct.pack("!H", checksum) + tcp[18:]
    header = struct.pack("!IHBB16s16s", 6 << 28, len(tcp), smoke.TCP, 64, source, destination)
    return smoke.wire.TAP_MAC + smoke.wire.GUEST_MAC + smoke.ETH_IPV6 + header + tcp


class Ipv6HarnessTests(unittest.TestCase):
    def test_guest_ipv6_tcp_forwarding_records_exact_tuples(self):
        guest = IPv6Address("2001:db8:1:2:1022:3344:5566:7788").packed
        frames = (guest_synack(guest, smoke.HOST.packed, 50000),
                  guest_synack(guest, smoke.OFF_LINK_HOST.packed, 50001))
        with tempfile.TemporaryFile() as tap:
            peer = smoke.Ipv6Peer(None, tap.fileno())
            peer.dad_address = guest
            for frame in frames:
                self.assertIsNone(peer.guest_frame(frame))
            tap.seek(0)
            self.assertEqual(tap.read(), b"".join(frames))

        self.assertEqual(
            [(event["family"], event["direction"], event["source"], event["source_port"],
              event["destination"], event["destination_port"], event["flags"])
             for event in peer.tcp_trace.snapshot()],
            [(6, "guest-to-tap", guest, 443, smoke.HOST.packed, 50000, 0x12),
             (6, "guest-to-tap", guest, 443, smoke.OFF_LINK_HOST.packed, 50001, 0x12)],
        )

    def test_invalid_guest_ipv6_tcp_is_excluded_from_trace(self):
        peer = smoke.Ipv6Peer(None, None)
        peer.dad_address = IPv6Address("2001:db8:1:2:1022:3344:5566:7788").packed
        frame = guest_synack(peer.dad_address, smoke.HOST.packed, 50000)
        bad_checksum = frame[:-1] + bytes((frame[-1] ^ 1,))
        with self.assertRaisesRegex(RuntimeError, "IPv6 Ethernet or payload length"):
            peer.guest_frame(frame[:-1])
        with self.assertRaisesRegex(RuntimeError, "TCP tuple or checksum"):
            peer.guest_frame(bad_checksum)
        peer.require_silent_tcp.set()
        with self.assertRaisesRegex(RuntimeError, "malformed Neighbor Advertisement"):
            peer.guest_frame(frame)
        self.assertEqual(peer.tcp_trace.snapshot(), ())

    def test_wait_address_preserves_early_observation_and_checks_prefix(self):
        peer = smoke.Ipv6Peer(None, None)
        valid = IPv6Address("2001:db8:1:2:1022:3344:5566:7788")
        peer.dad_address = valid.packed
        peer.events.record("DAD")
        self.assertEqual(smoke.wait_address(peer, 0.1), valid)
        for invalid in (b"short", IPv6Address("fe80::2").packed,
                        IPv6Address("2001:db8:1:2::").packed,
                        IPv6Address("2001:db8:1:2:1222::1").packed):
            with self.subTest(address=invalid), self.assertRaisesRegex(RuntimeError, "SLAAC address"):
                peer.dad_address = invalid
                smoke.wait_address(peer, 0.1)

    def test_missing_dad_fails_at_a_bounded_deadline(self):
        peer = smoke.Ipv6Peer(None, None)
        begin = time.monotonic()
        with self.assertRaisesRegex(RuntimeError, "missing DAD"):
            smoke.wait_address(peer, 0.03)
        self.assertLess(time.monotonic() - begin, 1)

    def test_malformed_dad_does_not_supply_an_address(self):
        peer = smoke.Ipv6Peer(None, None)
        target = IPv6Address("2001:db8:1:2:1022:3344:5566:7788").packed
        packet = smoke.solicitation(bytes(16), target, smoke.wire.GUEST_MAC)
        malformed = bytearray(packet)
        malformed[21] = 64
        with self.assertRaisesRegex(RuntimeError, "guest Neighbor Discovery"):
            peer.guest_frame(bytes(malformed))
        self.assertIsNone(peer.dad_address)
        peer.guest_frame(packet)
        self.assertEqual(smoke.wait_address(peer, 0.1).packed, target)

    def test_early_neighbor_reply_is_rejected(self):
        peer = smoke.Ipv6Peer(None, None)
        guest = IPv6Address("2001:db8:1:2:1022:3344:5566:7788")
        peer.dad_started = time.monotonic()

        def premature_reply(_frame):
            peer.guest_na_seen.set()
            return time.monotonic()

        peer.inject = premature_reply
        with self.assertRaisesRegex(RuntimeError, "before DAD completed"):
            smoke.require_dad_silence(peer, guest)

    def test_bad_ra_uses_a_distinct_router_and_prefix(self):
        good = smoke.router_advertisement(30, 60)
        bad = smoke.router_advertisement(30, 60, valid=False)
        self.assertEqual((good[21], bad[21]), (255, 64))
        self.assertNotEqual(good[6:12], bad[6:12])       # Ethernet source.
        self.assertNotEqual(good[22:38], bad[22:38])     # IPv6 router.
        self.assertNotEqual(good[-16:], bad[-16:])      # SLAAC prefix.
        self.assertEqual(smoke.upper_checksum(bad[22:38], bad[38:54], 58, bad[54:]), 0)

    def test_startup_failure_reports_guest_marker(self):
        with subprocess.Popen(
            [sys.executable, "-c", "print('K18 ARM product DHCP init failed')"],
            stdout=subprocess.PIPE,
        ) as process:
            with self.assertRaisesRegex(RuntimeError, "DHCP init failed"):
                smoke.wait_for_https(process, 1)

    def test_missing_listener_marker_has_bounded_wait(self):
        with subprocess.Popen([sys.executable, "-c", "import time; time.sleep(5)"],
                              stdout=subprocess.PIPE) as process:
            try:
                begin = time.monotonic()
                with self.assertRaisesRegex(RuntimeError, "HTTPS listening"):
                    smoke.wait_for_https(process, 0.05)
                self.assertLess(time.monotonic() - begin, 1)
            finally:
                process.terminate()

    def test_https_eof_is_a_failure(self):
        requester, responder = socket.socketpair()
        with requester, responder:
            responder.shutdown(socket.SHUT_WR)
            with self.assertRaisesRegex(RuntimeError, "HTTP"):
                smoke.request_page(requester, head_only=False)


if __name__ == "__main__":
    unittest.main()
