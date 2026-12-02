import importlib.util
from pathlib import Path
import unittest


MODULE_PATH = Path(__file__).parents[1] / "tools" / "qemu-tls-smoke.py"
SPEC = importlib.util.spec_from_file_location("qemu_tls_smoke", MODULE_PATH)
qemu_tls_smoke = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(qemu_tls_smoke)


class QemuTlsFrameTests(unittest.TestCase):
    def make_frame(self, payload=b"hello"):
        return qemu_tls_smoke._NET.tcp_frame(
            qemu_tls_smoke._NET.GUEST_MAC, qemu_tls_smoke._NET.HOST_MAC,
            qemu_tls_smoke._NET.HOST_IP, qemu_tls_smoke._NET.GUEST_IP,
            443, qemu_tls_smoke.CLIENT_PORT, 23, 42, 0x18, payload,
        )

    def test_parses_ipv4_tcp_data(self):
        fields = qemu_tls_smoke.parse_tcp4(self.make_frame())
        self.assertEqual(fields, (443, qemu_tls_smoke.CLIENT_PORT, 23, 42, 0x18, b"hello"))

    def test_rejects_truncated_bad_protocol_and_fragmented_frames(self):
        frame = self.make_frame()
        self.assertIsNone(qemu_tls_smoke.parse_tcp4(frame[:-1]))
        wrong_protocol = bytearray(frame)
        wrong_protocol[14 + 9] = 17
        self.assertIsNone(qemu_tls_smoke.parse_tcp4(bytes(wrong_protocol)))
        fragmented = bytearray(frame)
        fragmented[14 + 6:14 + 8] = b"\x20\x00"
        self.assertIsNone(qemu_tls_smoke.parse_tcp4(bytes(fragmented)))


if __name__ == "__main__":
    unittest.main()
