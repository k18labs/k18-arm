# SPDX-License-Identifier: Apache-2.0
from pathlib import Path
import os
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from tools import qemu_handoff_reject as reject

RETURN = b'BdsDxe: failed to start Boot0002 "UEFI Misc Device": Load Error\r\n'
FALLBACK_RETURN = b"BdsDxe: No bootable option or device was found.\r\n"
BOOT = b"K18 ARM UEFI entry\r\nK18 ARM kernel SHA-256 pin mismatch\r\n"


class RejectionTests(unittest.TestCase):
    def test_requires_exact_final_rejection_after_ordered_firmware_markers(self):
        prefix = [b"K18 ARM UEFI entry", b"K18 ARM kernel SHA-256 pin verified",
                  b"K18 ARM kernel ELF loaded"]
        for n, (case, marker) in enumerate((
            ("tamper", b"K18 ARM kernel SHA-256 pin mismatch"),
            ("invalid-elf", b"K18 ARM kernel ELF rejected"),
            ("invalid-fdt", b"K18 ARM FDT rejected"),
        ), 1):
            lines = [*prefix[:n], marker]
            good = b"\r\n".join(lines) + b"\r\n"
            reject.check_output(case, good + RETURN + good + FALLBACK_RETURN)
            for bad in (good.replace(marker, marker + b" extra"), good + prefix[0],
                        good + b"K18 ARM kernel entry v1\n", good + b"K18 ARM diagnostic UART ready",
                        good + b"K18 ARM EBS trace ...\n", b"\n".join(lines[1:]) + b"\n"):
                with self.subTest(case=case, bad=bad), self.assertRaises(RuntimeError):
                    reject.check_output(case, good + RETURN + bad + FALLBACK_RETURN)

    def test_tamper_stages_one_changed_byte_preserving_input(self):
        with tempfile.TemporaryDirectory() as directory:
            original = Path(directory) / "input"
            original.write_bytes(b"independent finalized kernel")
            with reject.case_kernel("tamper", original) as staged:
                changed = staged.read_bytes()
                self.assertEqual(len(changed), len(original.read_bytes()))
                self.assertEqual(sum(x != y for x, y in zip(changed, original.read_bytes())), 1)
            self.assertEqual(original.read_bytes(), b"independent finalized kernel")
            self.assertFalse(staged.exists())

    def test_first_rejection_and_load_error_without_fallback_are_incomplete(self):
        with self.assertRaisesRegex(RuntimeError, "missing.*fallback"):
            reject.check_output("tamper", BOOT + RETURN)

    def test_incomplete_diagnostic_reports_captured_tail(self):
        with self.assertRaisesRegex(RuntimeError, "missing invalid-fdt rejection"):
            reject.check_output("invalid-fdt", b"firmware output\r\n")

    def test_aavmf_retry_requires_both_firmware_returns(self):
        reject.check_output("tamper", BOOT + RETURN + BOOT + FALLBACK_RETURN)
        for output in (BOOT, BOOT + RETURN.rstrip(), BOOT + FALLBACK_RETURN, RETURN + BOOT,
                       BOOT + BOOT, BOOT + RETURN + BOOT, BOOT + RETURN + BOOT + FALLBACK_RETURN.rstrip(),
                       BOOT + RETURN + BOOT + FALLBACK_RETURN + b"K18 ARM kernel entry v1"):
            with self.assertRaises(RuntimeError):
                reject.check_output("tamper", output)

    def test_live_emulator_parking_after_diagnostic_cannot_pass(self):
        for output in (BOOT, BOOT + RETURN + BOOT):
            with tempfile.TemporaryDirectory() as name:
                directory = Path(name)
                image = directory / "image"
                image.write_bytes(b"fixture")
                guest = directory / "guest"
                guest.write_text(f"#!{sys.executable}\nimport os,time\nos.write(1,{output!r})\ntime.sleep(3)\n")
                guest.chmod(0o755)
                runner = Path(reject.__file__)
                command = [sys.executable, runner, "--case", "tamper", "--efi", image,
                           "--kernel", image, "--firmware-code", image, "--firmware-vars", image,
                           "--qemu", guest, "--startup-timeout", "1", "--output-timeout", "0.1"]
                result = subprocess.run(command, capture_output=True, timeout=5)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn(b"return", result.stderr)

    def test_kernel_marker_queued_at_cutoff_rejects_even_without_a_newline(self):
        # The short initial read ends at the return line. Everything following
        # it is already queued when the clock reaches the observation deadline.
        first = BOOT + RETURN + BOOT + FALLBACK_RETURN
        output = first + b"ordinary firmware output\n" * 50 + b"K18 ARM kernel entry v1"
        program = "import os,sys,time; os.write(1,sys.argv[1].encode()); time.sleep(3)"
        with subprocess.Popen([sys.executable, "-c", program, output.decode()],
                              stdout=subprocess.PIPE) as proc:
            read = os.read
            clock = iter((0, 0, 0, 20))
            try:
                with patch("time.monotonic", side_effect=lambda: next(clock, 20)), \
                     patch("os.read", side_effect=lambda fd, n: read(fd, min(n, len(first)))):
                    with self.assertRaisesRegex(RuntimeError, "kernel entry v1"):
                        reject.read_rejection(proc, "tamper", 10, 10)
            finally:
                proc.kill()

    def test_rejection_capture_bounds_and_early_exit(self):
        for program, error in (("import time; time.sleep(3)", "startup timed out"),
                               ("print('firmware')", "exited"),
                               ("import os,time; os.write(1, b'x'*65537); time.sleep(3)", "output limit")):
            with subprocess.Popen([sys.executable, "-c", program], stdout=subprocess.PIPE) as proc:
                try:
                    with self.assertRaisesRegex(RuntimeError, error):
                        reject.read_rejection(proc, "tamper", 0.15, 0.15)
                finally:
                    proc.kill()
