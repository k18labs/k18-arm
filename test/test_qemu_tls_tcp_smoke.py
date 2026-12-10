# SPDX-License-Identifier: Apache-2.0
# Modified by K18 ARM contributors in 2026.
"""Contract tests for the strict QEMU/OpenSSL TLS-over-TCP harness."""

import io
import math
from pathlib import Path
import subprocess
import tempfile
import unittest
from contextlib import nullcontext
from types import SimpleNamespace
from unittest import mock

from tools import qemu_tls_tcp_smoke as harness


EXPECTED_HTTP = (
    b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\nConnection: close\r\n"
    b"Content-Type: text/plain\r\n\r\nK18 ARM OK!\n"
)


class QemuTlsTcpSmokeTests(unittest.TestCase):
    def test_qemu_argv_uses_entropy_cpu_strict_machine_and_loopback_forward(self):
        argv = harness.qemu_argv(
            "strict-qemu", "firmware-code.fd", "vars.fd", "disk",
            host_port=28443, cpu="neoverse-n2",
        )
        self.assertIn("-cpu", argv)
        self.assertEqual(argv[argv.index("-cpu") + 1], "neoverse-n2")
        self.assertEqual(argv[argv.index("-machine") + 1], "virt-10.2,acpi=off")
        self.assertEqual(argv[argv.index("-smp") + 1], "1")
        netdev = argv[argv.index("-netdev") + 1]
        self.assertIn("hostfwd=tcp:127.0.0.1:28443-:18443", netdev)
        self.assertIn("-semihosting-config", argv)

    def test_qemu_argv_bounds_smp_cpu_count(self):
        for count in (1, 2, 8):
            argv = harness.qemu_argv("qemu", "code", "vars", "disk",
                                     host_port=28443, smp_cpus=count)
            self.assertEqual(argv[argv.index("-smp") + 1], str(count))
        for count in (0, 9, "2", True):
            with self.subTest(count=count), self.assertRaisesRegex(ValueError, "SMP CPU count"):
                harness.qemu_argv("qemu", "code", "vars", "disk",
                                  host_port=28443, smp_cpus=count)

    def test_openssl_argv_pins_tls13_authentication_and_supported_crypto(self):
        argv = harness.openssl_argv("openssl", "localhost", 28443, "ca.pem")
        self.assertEqual(argv[argv.index("-tls1_3")], "-tls1_3")
        self.assertIn("TLS_AES_128_GCM_SHA256", argv[argv.index("-ciphersuites") + 1])
        self.assertIn("X25519", argv[argv.index("-groups") + 1])
        self.assertIn("ecdsa_secp256r1_sha256", argv[argv.index("-sigalgs") + 1])
        self.assertIn("-verify_return_error", argv)
        self.assertEqual(argv[argv.index("-verify_hostname") + 1], "localhost")
        self.assertEqual(argv[argv.index("-CAfile") + 1], "ca.pem")
        self.assertIn("-ign_eof", argv)

    def test_client_result_requires_exact_http_verified_peer_and_close_notify(self):
        result = subprocess.CompletedProcess(
            args=["openssl"], returncode=0, stdout=EXPECTED_HTTP,
            stderr=b"Verification: OK\nProtocol version: TLSv1.3\n"
                   b"SSL3 alert read:warning:close notify\n",
        )
        harness.verify_client_result(result)
        def result_with(**changes):
            values = {"args": result.args, "returncode": result.returncode,
                      "stdout": result.stdout, "stderr": result.stderr}
            values.update(changes)
            return subprocess.CompletedProcess(**values)
        with self.assertRaisesRegex(RuntimeError, "close_notify"):
            harness.verify_client_result(result_with(
                stderr=b"Verification: OK\nProtocol version: TLSv1.3\n"))
        with self.assertRaisesRegex(RuntimeError, "peer close_notify"):
            harness.verify_client_result(result_with(
                stderr=b"Verification: OK\nProtocol version: TLSv1.3\n"
                       b"SSL3 alert write:warning:close notify\n"))
        with self.assertRaisesRegex(RuntimeError, "HTTP response"):
            harness.verify_client_result(result_with(stdout=b"partial response"))
        with self.assertRaisesRegex(RuntimeError, "OpenSSL client failed"):
            harness.verify_client_result(result_with(returncode=1))

    def test_bad_trust_and_stalled_handshake_cannot_satisfy_success_contract(self):
        bad_trust = subprocess.CompletedProcess(
            args=["openssl"], returncode=1, stdout=b"",
            stderr=b"Verification error: self-signed certificate\n",
        )
        with self.assertRaisesRegex(RuntimeError, "OpenSSL client failed"):
            harness.verify_client_result(bad_trust)
        stalled = subprocess.TimeoutExpired("openssl s_client", 1, output=b"", stderr=b"")
        identity = SimpleNamespace(manifest=Path("manifest.json"), certificate=Path("ca.pem"))
        qemu = SimpleNamespace(stdout=io.BytesIO(b""))
        with mock.patch.object(harness, "temporary_test_identity", return_value=nullcontext(identity)), \
             mock.patch.object(harness, "build_test_image", return_value=(Path("efi"), Path("kernel"))), \
             mock.patch.object(harness, "reserve_host_port", return_value=28443), \
             mock.patch.object(harness, "qemu_session", return_value=nullcontext(qemu)), \
             mock.patch.object(harness, "run_openssl_client", side_effect=stalled), \
             mock.patch.object(harness, "read_available_serial", return_value=b"UART captured"):
            with self.assertRaisesRegex(RuntimeError, "timed out") as caught:
                harness.run("strict-qemu", "code.fd", "vars.fd")
        self.assertIn("UART captured", str(caught.exception))

    def test_rng_failure_marker_blocks_readiness_and_cleans_up_qemu(self):
        process = mock.MagicMock()
        process.poll.return_value = None
        process.stdout = io.BytesIO(b"")
        process.__enter__.return_value = process
        process.__exit__.return_value = False
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            files = []
            for name in ("efi", "kernel", "code", "vars"):
                path = root / name
                path.write_bytes(b"fixture")
                files.append(path)
            failure = RuntimeError("QEMU emitted forbidden marker: K18 ARM TLS test RNG init failed")
            with mock.patch.object(harness.subprocess, "Popen", return_value=process) as popen, \
                 mock.patch.object(harness, "wait_for_boot_markers", side_effect=failure) as wait:
                with self.assertRaisesRegex(RuntimeError, "RNG init failed"):
                    with harness.qemu_session(
                        root / "qemu", files[0], files[1], "strict-qemu", files[2], files[3],
                        host_port=28443, cpu="cortex-a72",
                    ):
                        self.fail("RNG failure must block TLS readiness")
            expected, options = wait.call_args.args[1], wait.call_args.kwargs
            self.assertEqual(expected[-1], harness.LISTENING_MARKER)
            self.assertIn(harness.RNG_FAILURE_MARKER, options["forbidden"])
            command = popen.call_args.args[0]
            self.assertEqual(command[command.index("-cpu") + 1], "cortex-a72")
        process.terminate.assert_called_once()
        process.wait.assert_called_once()

    def test_qemu_session_terminates_child_when_client_fails(self):
        process = mock.MagicMock()
        process.poll.return_value = None
        process.stdout = io.BytesIO(b"")
        process.__enter__.return_value = process
        process.__exit__.return_value = False
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            files = []
            for name in ("efi", "kernel", "code", "vars"):
                path = root / name
                path.write_bytes(b"fixture")
                files.append(path)
            with mock.patch.object(harness.subprocess, "Popen", return_value=process), \
                 mock.patch.object(harness, "wait_for_boot_markers"):
                with self.assertRaisesRegex(RuntimeError, "client failed"):
                    with harness.qemu_session(
                        root / "qemu", files[0], files[1], "strict-qemu", files[2], files[3],
                        host_port=28443, startup_timeout=2,
                    ):
                        raise RuntimeError("client failed")
        process.terminate.assert_called_once()
        process.wait.assert_called_once()

    def test_timeout_validation_rejects_zero_negative_and_nonfinite_values(self):
        for value in (0, -1, math.inf, math.nan):
            with self.subTest(value=value), self.assertRaises(ValueError):
                harness.positive_timeout(value)
        self.assertEqual(harness.positive_timeout(1.25), 1.25)


if __name__ == "__main__":
    unittest.main()
