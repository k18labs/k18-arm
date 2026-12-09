#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
import socket
import threading
import unittest

from tools import qemu_tcp_service_smoke as smoke


class QemuTcpServiceHarnessTests(unittest.TestCase):
    def test_payloads_cover_binary_and_second_connection_cases(self):
        self.assertEqual(len(smoke.TEST_PAYLOADS), 2)
        self.assertIn(b"\x00", smoke.TEST_PAYLOADS[0])

    def test_serial_debug_markers_distinguish_receive_and_send_results(self):
        self.assertIn(b"K18 ARM test TCP echo RX payload received", smoke.DEBUG_MARKERS)
        self.assertIn(b"K18 ARM test TCP echo SEND queued", smoke.DEBUG_MARKERS)
        self.assertIn(b"K18 ARM test TCP echo SEND accepted", smoke.DEBUG_MARKERS)
        self.assertIn(b"K18 ARM test TCP echo SEND busy", smoke.DEBUG_MARKERS)

    def test_loopback_port_reservation_returns_usable_port_number(self):
        port = smoke.reserve_loopback_port()
        self.assertGreater(port, 0)
        self.assertLessEqual(port, 65535)

    def test_exact_read_handles_fragmented_stream(self):
        left, right = socket.socketpair()
        try:
            sender = threading.Thread(target=lambda: (right.sendall(b"ab"), right.sendall(b"cd")))
            sender.start()
            self.assertEqual(smoke._read_exact(left, 4), b"abcd")
            sender.join(timeout=1)
        finally:
            left.close()
            right.close()

    def test_peer_close_waits_for_eof_and_rejects_extra_bytes(self):
        left, right = socket.socketpair()
        try:
            right.shutdown(socket.SHUT_WR)
            smoke._read_until_eof(left)
        finally:
            left.close()
            right.close()

        left, right = socket.socketpair()
        try:
            right.sendall(b"unexpected")
            with self.assertRaisesRegex(RuntimeError, "unexpected bytes after echo"):
                smoke._read_until_eof(left)
        finally:
            left.close()
            right.close()


if __name__ == "__main__":
    unittest.main()
