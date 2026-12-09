# SPDX-License-Identifier: Apache-2.0
"""Check the production HTTPS request timer at the authenticated input boundary."""

import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


class HttpsDeadlineTests(unittest.TestCase):
    def test_fragmented_request_keeps_original_deadline(self):
        def host_path(path):
            if os.name != "nt":
                return str(path)
            return subprocess.check_output(["wsl", "-e", "wslpath", "-a", str(path)], text=True).strip()

        def invoke(args):
            if os.name == "nt":
                args = ["wsl", "-e", "sh", "-c", shlex.join(args)]
            result = subprocess.run(args, capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            return result.stdout + result.stderr

        with tempfile.TemporaryDirectory() as scratch:
            directory = Path(scratch)
            (directory / "identity.inc").write_text(".equ K18_TLS_EE_CERT_FLIGHT_BYTES, 20\n")
            (directory / "site.inc").write_text("".join(
                f".equ {name}, 0\n" for name in
                ("SITE_LEN", "PT_MASK", "RESPONSE_COUNT", "AT_OFF", "A_400", "A_404", "A_405")
            ))
            image = host_path(directory / "model.elf")
            invoke([os.environ.get("CLANG", "clang"), "--target=aarch64-none-elf", "-fuse-ld=lld",
                    "-nostdlib", "-Wl,--build-id=none", "-I" + host_path(directory),
                    "-Wl,-T," + host_path(ROOT / "test/net_service_model.ld"),
                    host_path(ROOT / "test/net_https_deadline_model.S"), "-o", image])
            output = invoke([os.environ.get("QEMU", "qemu-system-aarch64"),
                             "-machine", "virt", "-cpu", "cortex-a57", "-m", "128M", "-nographic",
                             "-semihosting-config", "enable=on,target=native",
                             "-device", f"loader,file={image},cpu-num=0"])
            self.assertIn("HTTPS_REQUEST_DEADLINE_PASS", output)


if __name__ == "__main__":
    unittest.main()
