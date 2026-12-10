# SPDX-License-Identifier: Apache-2.0
"""Unit checks for the sequential strict-QEMU HTTPS client lifecycle harness."""

import time
import unittest

from tools import qemu_https_client_lifecycle as lifecycle


HOST = lifecycle.HOST_ADDRESS
GUEST = lifecycle.GUEST_ADDRESS


class FakeTrace:
    def __init__(self, events=()):
        self.events = tuple(events)

    def snapshot(self):
        return self.events


def event(source, source_port, destination, destination_port, flags, at,
          *, sequence=0, acknowledgment=0, payload_bytes=0):
    return {
        "family": 4,
        "source": source,
        "source_port": source_port,
        "destination": destination,
        "destination_port": destination_port,
        "direction": "unit-test",
        "flags": flags,
        "sequence": sequence,
        "acknowledgment": acknowledgment,
        "payload_bytes": payload_bytes,
        "timestamp": at,
    }


class HttpsClientLifecycleTests(unittest.TestCase):
    def test_clean_close_requires_handshake_and_fin_from_both_directions(self):
        now = time.monotonic()
        trace = FakeTrace((
            event(HOST, 43000, GUEST, 443, 0x02, now),
            event(GUEST, 443, HOST, 43000, 0x12, now + 0.01),
            event(GUEST, 443, HOST, 43000, 0x11, now + 0.02,
                  sequence=200, acknowledgment=101),
            event(HOST, 43000, GUEST, 443, 0x11, now + 0.03,
                  sequence=300, acknowledgment=201),
        ))
        self.assertEqual(lifecycle.assert_clean_tcp_close(trace, 43000, timeout=0.05),
                         now + 0.03)

    def test_clean_close_rejects_reset(self):
        now = time.monotonic()
        trace = FakeTrace((event(HOST, 43000, GUEST, 443, 0x02, now),
                           event(GUEST, 443, HOST, 43000, 0x04, now + 0.01)))
        with self.assertRaisesRegex(RuntimeError, "TCP RST"):
            lifecycle.assert_clean_tcp_close(trace, 43000, timeout=0.05)

    def test_clean_close_accepts_guest_fin_after_client_fin(self):
        now = time.monotonic()
        trace = FakeTrace((
            event(HOST, 43000, GUEST, 443, 0x02, now),
            event(GUEST, 443, HOST, 43000, 0x12, now + 0.01),
            event(HOST, 43000, GUEST, 443, 0x11, now + 0.02,
                  sequence=300, acknowledgment=101),
            event(GUEST, 443, HOST, 43000, 0x11, now + 0.03,
                  sequence=200, acknowledgment=301),
            event(HOST, 43000, GUEST, 443, 0x10, now + 0.04,
                  sequence=301, acknowledgment=201),
        ))
        self.assertEqual(lifecycle.assert_clean_tcp_close(trace, 43000, timeout=0.05),
                         now + 0.03)

    def test_clean_close_requires_ack_for_guest_fin(self):
        now = time.monotonic()
        trace = FakeTrace((
            event(HOST, 43000, GUEST, 443, 0x02, now),
            event(GUEST, 443, HOST, 43000, 0x12, now + 0.01),
            event(HOST, 43000, GUEST, 443, 0x11, now + 0.02,
                  sequence=300, acknowledgment=101),
            event(GUEST, 443, HOST, 43000, 0x11, now + 0.03,
                  sequence=200, acknowledgment=301),
        ))
        with self.assertRaisesRegex(RuntimeError, "final_ACK=False"):
            lifecycle.assert_clean_tcp_close(trace, 43000, timeout=0.05)

    def test_trace_tuple_filter_is_limited_to_requested_client_and_time(self):
        now = time.monotonic()
        trace = FakeTrace((
            event(HOST, 43000, GUEST, 443, 0x02, now - 1),
            event(HOST, 43001, GUEST, 443, 0x02, now),
            event(HOST, 43001, GUEST, 80, 0x02, now + 0.01),
            event(HOST, 43001, GUEST, 443, 0x02, now + 0.02),
        ))
        selected = lifecycle._tuple_events(trace, 43001, since=now)
        self.assertEqual([item["timestamp"] for item in selected], [now, now + 0.02])

    def test_too_short_lifecycle_timeout_is_rejected_before_setup(self):
        with self.assertRaisesRegex(ValueError, "three TLS client lifetimes"):
            lifecycle.run("qemu", "code.fd", "vars.fd", lifetime_timeout=1)


if __name__ == "__main__":
    unittest.main()
