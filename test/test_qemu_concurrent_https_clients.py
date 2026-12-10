# SPDX-License-Identifier: Apache-2.0
"""Unit tests for test-only concurrent HTTPS coordination and TAP evidence."""

import unittest
import time

from tools import qemu_concurrent_https_clients as clients
from tools import qemu_dhcp_peer as wire
from tools import qemu_https_product_smoke as https
from tools import qemu_tls_tcp_smoke as tls


def tcp4(source, destination, source_port, destination_port, flags):
    import socket
    import struct

    tcp_header = struct.pack("!HHIIHHHH", source_port, destination_port,
                             0, 0, 5 << 12 | flags, 65535, 0, 0)
    ip_header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 40, 1, 0, 64, 6, 0,
                            socket.inet_aton(source), socket.inet_aton(destination))
    return bytes.fromhex("0200000000010200000000020800") + ip_header + tcp_header


class FakeTracker:
    def __init__(self):
        self.first = None
        self.completed_at = None
        self.started = []
        self.ready = []

    def assert_tcp_overlap(self, at, minimum):
        self.completed_at = at
        if minimum != 2 or self.first is None or self.first.finished:
            raise RuntimeError("clients were not overlapping")
        if self.first.sent != clients.PARTIAL_REQUEST:
            raise RuntimeError("client A did not retain a partial HTTP request")
        return ("tuple-a", "tuple-b")


class FakeSession:
    def __init__(self, tracker, response=https.SITE_BODY):
        self.tracker = tracker
        self.response = response
        self.sent = b""
        self.finished = False
        self.started_at = time.monotonic()
        self.tls_ready_at = None
        tracker.started.append(self)

    def wait_tls_ready(self, timeout=None):
        if len(self.tracker.started) != 2:
            raise RuntimeError("both TLS clients must start before handshake waits")
        self.tracker.ready.append(self)
        self.tls_ready_at = time.monotonic()

    def send(self, value):
        if len(self.tracker.ready) != 2:
            raise RuntimeError("both TLS handshakes must finish before HTTP traffic")
        self.sent += value
        if self.tracker.first is None:
            self.tracker.first = self

    def read_response(self, *, head_only=False, timeout=None):
        self.tracker.first = self.tracker.first or self
        response = (b"HTTP/1.1 200 OK\r\nContent-Length: "
                    + str(len(self.response)).encode()
                    + b"\r\nContent-Type: text/html\r\n\r\n" + self.response)
        https._verify_response(response, head_only=head_only)
        return response, 123.0

    def finish(self):
        self.finished = True

    def abort(self):
        return None


class ConcurrentClientTests(unittest.TestCase):
    def test_openssl_send_records_successful_pipe_write(self):
        session = clients.OpenSSLSession.__new__(clients.OpenSSLSession)
        class FakeTlsSocket:
            def __init__(self):
                self.sent = bytearray()

            def sendall(self, data):
                self.sent.extend(data)

        tls_socket = FakeTlsSocket()
        session.socket = tls_socket
        session.send_events = []

        session.send(clients.GET_REQUEST)

        self.assertEqual(bytes(tls_socket.sent), clients.GET_REQUEST)
        self.assertEqual(session.send_events[0][1:],
                         (len(clients.GET_REQUEST), len(clients.GET_REQUEST),
                          clients.GET_REQUEST))

    def test_finish_waits_for_verified_peer_close_notify(self):
        class FakeTlsSocket:
            def __init__(self):
                self.closed = False
                self.timeout = None

            def settimeout(self, timeout):
                self.timeout = timeout

            def unwrap(self):
                return self

            def close(self):
                self.closed = True

        session = clients.OpenSSLSession.__new__(clients.OpenSSLSession)
        session.timeout = 1
        session.socket = FakeTlsSocket()
        session._stdout = bytearray(b"response")
        session.tls_ready_at = 1
        session._peer_close_notify = False

        stdout, diagnostics = session.finish()

        self.assertEqual(stdout, b"response")
        self.assertIn(b"close_notify received", diagnostics)
        self.assertTrue(session.socket.closed)

    def test_pair_keeps_a_partial_while_b_completes_and_checks_response(self):
        tracker = FakeTracker()
        sessions = []

        def factory(*_args, **_kwargs):
            session = FakeSession(tracker)
            sessions.append(session)
            return session

        result = clients.run_overlapping_pair(
            "openssl", "192.0.2.15", 443, "ca.pem", tracker,
            session_factory=factory,
        )
        self.assertEqual(len(sessions), 2)
        self.assertEqual(sessions[0].sent, clients.PARTIAL_REQUEST + clients.REQUEST_SUFFIX)
        self.assertEqual(sessions[1].sent, clients.GET_REQUEST)
        self.assertEqual(tracker.completed_at, 123.0)
        self.assertIn("overlap_at", result)

    def test_pair_aborts_when_b_response_is_malformed(self):
        tracker = FakeTracker()
        sessions = []

        def factory(*_args, **_kwargs):
            session = FakeSession(tracker, response=b"wrong")
            sessions.append(session)
            return session

        with self.assertRaisesRegex(RuntimeError, "packed-site"):
            clients.run_overlapping_pair(
                "openssl", "192.0.2.15", 443, "ca.pem", tracker,
                session_factory=factory,
            )
        self.assertTrue(all(session.finished is False for session in sessions))

    def test_openssl_client_requires_chain_hostname_tls13_and_clean_eof(self):
        argv = tls.openssl_argv(
            "openssl", "192.0.2.15", 443, "ca.pem", hostname="localhost", ignore_eof=False,
        )
        self.assertIn("-verify_return_error", argv)
        self.assertEqual(argv[argv.index("-verify_hostname") + 1], "localhost")
        self.assertEqual(argv[argv.index("-tls1_3")], "-tls1_3")
        self.assertNotIn("-ign_eof", argv)
        self.assertIn("localhost", argv[argv.index("-servername") + 1])

    def test_tcp_tuple_tracker_requires_two_live_established_connections(self):
        trace = wire.TcpTupleTrace()
        trace.record(tcp4("192.0.2.15", "192.0.2.2", 40001, 443, 0x02), "guest-to-tap", 1.0)
        trace.record(tcp4("192.0.2.2", "192.0.2.15", 443, 40001, 0x12), "tap-to-guest", 1.1)
        trace.record(tcp4("192.0.2.15", "192.0.2.2", 40002, 443, 0x02), "guest-to-tap", 1.2)
        trace.record(tcp4("192.0.2.2", "192.0.2.15", 443, 40002, 0x12), "tap-to-guest", 1.3)
        self.assertEqual(len(trace.assert_overlap(1.4)), 2)
        with self.assertRaisesRegex(RuntimeError, "expected 2 overlapping"):
            trace.assert_overlap(1.0)

    def test_tuple_trace_excludes_reset_or_fully_closed_connections(self):
        for terminal_flags in (0x04, 0x11):
            trace = wire.TcpTupleTrace()
            trace.record(tcp4("192.0.2.15", "192.0.2.2", 40001, 443, 0x02), "guest-to-tap", 1.0)
            trace.record(tcp4("192.0.2.2", "192.0.2.15", 443, 40001, 0x12), "tap-to-guest", 1.1)
            trace.record(tcp4("192.0.2.15", "192.0.2.2", 40001, 443, terminal_flags),
                         "guest-to-tap", 1.2)
            if terminal_flags == 0x11:
                trace.record(tcp4("192.0.2.2", "192.0.2.15", 443, 40001, 0x11),
                             "tap-to-guest", 1.3)
            with self.subTest(flags=terminal_flags):
                self.assertEqual(trace.active(2.0), ())

    def test_tcp_trace_records_sequence_acknowledgment_and_payload_length(self):
        import socket
        import struct

        source = socket.inet_aton("192.0.2.1")
        destination = socket.inet_aton("192.0.2.15")
        payload = b"client hello"
        tcp_header = struct.pack("!HHIIHHHH", 40001, 443, 0x12345678,
                                 0x90ABCDEF, 5 << 12 | 0x18, 65535, 0, 0)
        total = 20 + len(tcp_header) + len(payload)
        ip_header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 1, 0, 64, 6, 0,
                                source, destination)
        frame = bytes.fromhex("0200000000010200000000020800") + ip_header + tcp_header + payload

        observation = wire.tcp_observation(frame, "tap-to-guest", 2.0)

        self.assertEqual(observation["sequence"], 0x12345678)
        self.assertEqual(observation["acknowledgment"], 0x90ABCDEF)
        self.assertEqual(observation["payload_bytes"], len(payload))
        self.assertEqual(observation["advertised_window"], 65535)


if __name__ == "__main__":
    unittest.main()
