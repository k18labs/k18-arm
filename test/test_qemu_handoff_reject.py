from pathlib import Path
import tempfile
import unittest

from tools import qemu_handoff_reject as reject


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
            reject.check_output(case, good + b"firmware resumed\n")
            for bad in (good.replace(marker, marker + b" extra"), good + prefix[0],
                        good + b"K18 ARM kernel entry v1\n", good + b"K18 ARM diagnostic UART ready",
                        good + b"K18 ARM EBS trace ...\n", b"\n".join(lines[1:]) + b"\n"):
                with self.subTest(case=case, bad=bad), self.assertRaises(RuntimeError):
                    reject.check_output(case, bad)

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

    def test_aavmf_can_retry_the_image_after_it_returns_load_error(self):
        boot = b"K18 ARM UEFI entry\r\nK18 ARM kernel SHA-256 pin mismatch\r\n"
        returned = b'BdsDxe: failed to start Boot0002 "UEFI Misc Device": Load Error\r\n'
        reject.check_output("tamper", boot + returned + boot)
        for output in (boot + boot, boot + returned + boot.splitlines(keepends=True)[0],
                       boot + returned + boot + b"K18 ARM kernel entry v1"):
            with self.assertRaises(RuntimeError):
                reject.check_output("tamper", output)
