import importlib.util
from pathlib import Path
import unittest


MODULE_PATH = Path(__file__).parents[1] / "tools" / "qemu-net-smoke.py"
SPEC = importlib.util.spec_from_file_location("qemu_net_smoke", MODULE_PATH)
qemu_net_smoke = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(qemu_net_smoke)


class QemuDhcpRenewalParserTests(unittest.TestCase):
    def make_request(self, destination_mac, destination_ip, ciaddr, flags, options):
        bootp = bytearray(240)
        bootp[:3] = b"\x01\x01\x06"
        bootp[4:8] = (0x12345678).to_bytes(4, "big")
        bootp[10:12] = flags.to_bytes(2, "big")
        bootp[12:16] = ciaddr.to_bytes(4, "big")
        bootp[28:34] = qemu_net_smoke.GUEST_MAC
        bootp[236:240] = b"\x63\x82\x53\x63"
        payload = bytes(bootp) + bytes(options) + b"\xff"
        return qemu_net_smoke.udp_frame(
            destination_mac, qemu_net_smoke.GUEST_MAC,
            ciaddr or 0, destination_ip, 68, 67, payload,
        )

    def test_identifies_unicast_t1_request(self):
        frame = self.make_request(
            qemu_net_smoke.SERVER_MAC, qemu_net_smoke.SERVER_IP,
            qemu_net_smoke.GUEST_IP, 0, (53, 1, 3),
        )
        fields = qemu_net_smoke.parse_dhcp_frame(frame)
        self.assertEqual(fields["message_type"], 3)
        self.assertEqual(qemu_net_smoke.classify_dhcp_renewal(fields), "renewing")

    def test_identifies_broadcast_t2_request(self):
        frame = self.make_request(
            b"\xff" * 6, 0xFFFFFFFF, qemu_net_smoke.GUEST_IP, 0x8000, (53, 1, 3),
        )
        fields = qemu_net_smoke.parse_dhcp_frame(frame)
        self.assertEqual(qemu_net_smoke.classify_dhcp_renewal(fields), "rebinding")

    def test_does_not_misclassify_initial_selection_as_renewal(self):
        frame = self.make_request(
            b"\xff" * 6, 0xFFFFFFFF, 0, 0,
            (53, 1, 3, 50, 4, 192, 0, 2, 55, 54, 4, 192, 0, 2, 1),
        )
        fields = qemu_net_smoke.parse_dhcp_frame(frame)
        self.assertIsNone(qemu_net_smoke.classify_dhcp_renewal(fields))

    def test_rejects_truncated_dhcp_options(self):
        frame = self.make_request(
            qemu_net_smoke.SERVER_MAC, qemu_net_smoke.SERVER_IP,
            qemu_net_smoke.GUEST_IP, 0, (53, 3, 3),
        )
        self.assertIsNone(qemu_net_smoke.parse_dhcp_frame(frame))

    def test_short_lease_message_encodes_accelerated_timers(self):
        message = qemu_net_smoke.bootp_message(
            5, 0x12345678, qemu_net_smoke.GUEST_MAC, lease=12, t1=4, t2=8,
        )
        self.assertIn(bytes((51, 4, 0, 0, 0, 12)), message)
        self.assertIn(bytes((58, 4, 0, 0, 0, 4)), message)
        self.assertIn(bytes((59, 4, 0, 0, 0, 8)), message)

    def test_rejects_t1_request_sent_to_broadcast(self):
        frame = self.make_request(
            b"\xff" * 6, 0xFFFFFFFF, qemu_net_smoke.GUEST_IP, 0, (53, 1, 3),
        )
        fields = qemu_net_smoke.parse_dhcp_frame(frame)
        self.assertIsNone(qemu_net_smoke.classify_dhcp_renewal(fields))


class QemuIpv6FrameTests(unittest.TestCase):
    def test_ipv6_tcp_round_trip_frame_has_valid_pseudo_header_checksum(self):
        frame = qemu_net_smoke.tcp6_frame(
            qemu_net_smoke.GUEST_MAC, qemu_net_smoke.HOST_MAC,
            qemu_net_smoke.HOST_IPV6, qemu_net_smoke.GUEST_IPV6,
            12345, 80, 100, 0, 0x02, options=b"\x02\x04\x04\xb0",
        )
        fields = qemu_net_smoke.tcp6_fields(frame)
        self.assertIsNotNone(fields)
        self.assertEqual(fields[:5], (12345, 80, 100, 0, 0x02))
        self.assertEqual(frame[12:14], b"\x86\xdd")

    def test_rejects_corrupt_ipv6_tcp_checksum_and_extension_header(self):
        frame = bytearray(qemu_net_smoke.tcp6_frame(
            qemu_net_smoke.GUEST_MAC, qemu_net_smoke.HOST_MAC,
            qemu_net_smoke.HOST_IPV6, qemu_net_smoke.GUEST_IPV6,
            12345, 80, 100, 0, 0x02,
        ))
        frame[-1] ^= 1
        self.assertIsNone(qemu_net_smoke.tcp6_fields(bytes(frame)))
        frame[-1] ^= 1
        frame[14 + 6] = 44
        self.assertIsNone(qemu_net_smoke.tcp6_fields(bytes(frame)))

    def test_rejects_truncated_and_wrong_version_ipv6_frames(self):
        frame = bytearray(qemu_net_smoke.tcp6_frame(
            qemu_net_smoke.GUEST_MAC, qemu_net_smoke.HOST_MAC,
            qemu_net_smoke.HOST_IPV6, qemu_net_smoke.GUEST_IPV6,
            12345, 80, 100, 0, 0x02,
        ))
        self.assertIsNone(qemu_net_smoke.tcp6_fields(bytes(frame[:-1])))
        frame[14] = 0x40
        self.assertIsNone(qemu_net_smoke.tcp6_fields(bytes(frame)))

if __name__ == "__main__":
    unittest.main()
