# SPDX-License-Identifier: Apache-2.0
"""Contract checks for the strict QEMU HTTPS product smoke."""

import unittest

from tools import qemu_https_product_smoke as smoke
from tools import qemu_tls_tcp_smoke as tls_harness


class QemuHttpsProductSmokeTests(unittest.TestCase):
    def test_kernel_parks_on_return_from_product_https(self):
        from pathlib import Path

        source = (Path(__file__).resolve().parents[1] / "src/arm64/kernel_entry.S").read_text()
        self.assertRegex(source, r"bl\s+k18_https_after_dhcp\s+b\s+\.Lpark\b")

    def test_qemu_forward_targets_product_port_443(self):
        argv = tls_harness.qemu_argv(
            "strict-qemu", "firmware.fd", "vars.fd", "disk",
            host_port=28443, server_port=443,
        )
        netdev = argv[argv.index("-netdev") + 1]
        self.assertIn("hostfwd=tcp:127.0.0.1:28443-:443", netdev)

    def test_get_and_head_validate_packed_site_contract(self):
        response = (
            b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(smoke.SITE_BODY)).encode()
            + b"\r\nContent-Type: text/html\r\n\r\n" + smoke.SITE_BODY
        )
        smoke._verify_response(response, head_only=False)
        smoke._verify_response(response[:-len(smoke.SITE_BODY)], head_only=True)

    def test_rejects_malformed_head_and_get_responses(self):
        with self.assertRaisesRegex(RuntimeError, "unexpected HTTP response"):
            smoke._verify_response(b"bad", head_only=False)
        with self.assertRaisesRegex(RuntimeError, "HEAD response included"):
            smoke._verify_response(
                b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(smoke.SITE_BODY)).encode()
                + b"\r\n\r\n" + smoke.SITE_BODY,
                head_only=True,
            )

    def test_product_client_does_not_ignore_eof(self):
        argv = tls_harness.openssl_argv(
            "openssl", "localhost", 28443, "ca.pem", hostname="localhost", ignore_eof=False,
        )
        self.assertNotIn("-ign_eof", argv)
        self.assertIn("-verify_return_error", argv)
        self.assertEqual(argv[argv.index("-verify_hostname") + 1], "localhost")


if __name__ == "__main__":
    unittest.main()
