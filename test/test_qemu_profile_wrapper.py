# SPDX-License-Identifier: Apache-2.0
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


WRAPPER = Path(__file__).resolve().parents[1] / "tools" / "qemu-profile" / "qemu-virt-no-acpi"


class QemuProfileWrapperTests(unittest.TestCase):
    def run_with_fake_qemu(self, *args):
        directory = tempfile.TemporaryDirectory(prefix="k18-qemu-wrapper-")
        self.addCleanup(directory.cleanup)
        fake_qemu = Path(directory.name) / "fake-qemu"
        fake_qemu.write_text(
            "#!/usr/bin/env python3\n"
            "import sys\n"
            "print(' '.join(sys.argv[1:]))\n",
            encoding="utf-8",
        )
        fake_qemu.chmod(0o755)
        env = os.environ.copy()
        env["K18_QEMU_SYSTEM_AARCH64"] = str(fake_qemu)
        return subprocess.run([str(WRAPPER), *args], capture_output=True, text=True,
                              env=env, check=False)

    def test_version_passes_through_without_a_machine_option(self):
        result = self.run_with_fake_qemu("--version")

        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "--version\n")

    def test_machine_profile_is_normalized_and_other_options_are_preserved(self):
        result = self.run_with_fake_qemu("-machine", "virt,highmem=off", "-m", "256M")

        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout,
                         "-machine virt-10.2,acpi=off,highmem=off -m 256M\n")

    def test_conflicting_machine_profile_is_rejected(self):
        result = self.run_with_fake_qemu("-machine", "q35")

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("expected QEMU virt-10.2 machine", result.stderr)


if __name__ == "__main__":
    unittest.main()
