import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


RUNNER = Path(__file__).resolve().parents[1] / "tools/qemu_sha256_smoke.py"
MARKERS = (
    "K18 ARM SHA-256 empty",
    "K18 ARM SHA-256 abc",
    "K18 ARM SHA-256 55 bytes",
    "K18 ARM SHA-256 56 bytes",
    "K18 ARM SHA-256 64 bytes",
    "K18 ARM SHA-256 65 bytes",
    "K18 ARM SHA-256 128 bytes",
    "K18 ARM SHA-256 KAT PASS",
)
FAILURE = "K18 ARM SHA-256 KAT FAIL"


class QemuSha256Tests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        image = root / "image.efi"
        code = root / "code.fd"
        variables = root / "vars.fd"
        for path in (image, code, variables):
            path.touch()
        fake_qemu = root / "qemu"
        fake_qemu.write_text(
            "#!/usr/bin/env python3\n"
            "import os, sys, time\n"
            "sys.stdout.write(os.environ['FAKE_QEMU_OUTPUT'])\n"
            "sys.stdout.flush()\n"
            "if os.environ['FAKE_QEMU_WAIT'] == '1':\n"
            "    time.sleep(10)\n",
        )
        fake_qemu.chmod(0o755)
        self.command = [
            sys.executable, RUNNER, "--efi", image, "--qemu", fake_qemu,
            "--firmware-code", code, "--firmware-vars", variables, "--timeout", "0.5",
        ]

    def boot(self, lines, wait=False):
        result = subprocess.run(
            self.command, capture_output=True, text=True, timeout=5,
            env={
                **os.environ,
                "FAKE_QEMU_OUTPUT": "".join(f"{line}\r\n" for line in lines),
                "FAKE_QEMU_WAIT": "1" if wait else "0",
            },
        )
        return result

    def test_accepts_all_markers_in_order(self):
        result = self.boot(["booting", f"\x1b[32m{MARKERS[0]}\x1b[0m", *MARKERS[1:]], wait=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(MARKERS[-1], result.stdout)

    def test_rejects_missing_or_near_match_markers(self):
        for index, marker in enumerate(MARKERS):
            with self.subTest(marker=marker):
                result = self.boot([*MARKERS[:index], marker + " extra", *MARKERS[index + 1:]])
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn(marker, result.stderr)

    def test_rejects_reordered_markers(self):
        result = self.boot([MARKERS[1], MARKERS[0], *MARKERS[2:]])
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("out of order", result.stderr)

    def test_explicit_failure_rejects_a_later_success_sequence(self):
        result = self.boot([FAILURE, *MARKERS], wait=True)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn(FAILURE, result.stderr)

    def test_rejects_output_over_64k_before_markers(self):
        flood = ["x"] * 33000
        result = self.boot([*flood, *MARKERS])
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("output exceeded", result.stderr)

    def test_rejects_output_over_64k_after_partial_markers(self):
        flood = ["x"] * 33000
        result = self.boot([*MARKERS[:-1], *flood, MARKERS[-1]])
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("output exceeded", result.stderr)

    def test_times_out_when_qemu_stalls(self):
        result = self.boot(MARKERS[:1], wait=True)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("timed out", result.stderr)
        self.assertIn(MARKERS[1], result.stderr)


if __name__ == "__main__":
    unittest.main()
