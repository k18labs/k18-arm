from pathlib import Path
import os
import re
import subprocess
import sys
import tempfile
import unittest


GENERATOR = Path(__file__).resolve().parents[1] / "tools/mk_kernel_pin.py"
MAX_FILE_BYTES = 16 * 1024 * 1024
ABC_DIGEST = bytes.fromhex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")


class KernelPinTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        self.kernel = self.directory / "KERNEL.ELF"
        self.output = self.directory / "kernel_pin.inc"

    def run_generator(self, kernel=None):
        return subprocess.run(
            [sys.executable, GENERATOR, "--kernel", kernel or self.kernel, "--output", self.output],
            capture_output=True, text=True, timeout=10,
        )

    def generate(self, kernel=None):
        result = self.run_generator(kernel)
        self.assertEqual(result.returncode, 0, result.stderr)
        return self.output.read_bytes()

    def digest_from_include(self, include):
        self.assertRegex(include, rb"^\s*\.byte\s+0x[0-9a-f]{2}(?:,\s*0x[0-9a-f]{2}){31}\n\Z")
        return bytes(int(byte, 16) for byte in re.findall(rb"0x[0-9a-f]{2}", include))

    def test_identical_file_bytes_produce_the_same_include(self):
        self.kernel.write_bytes(b"abc")
        first = self.generate()
        other = self.directory / "another-file.elf"
        other.write_bytes(b"abc")
        os.utime(other, (0, 0))
        self.assertEqual(self.generate(other), first)
        self.assertEqual(self.digest_from_include(first), ABC_DIGEST)

    def test_changed_file_produces_a_different_pin(self):
        self.kernel.write_bytes(b"abc")
        original = self.digest_from_include(self.generate())
        self.kernel.write_bytes(b"abd")
        changed = self.digest_from_include(self.generate())
        self.assertNotEqual(changed, original)

    def test_accepts_file_at_size_limit(self):
        with self.kernel.open("wb") as source:
            source.truncate(MAX_FILE_BYTES)
        self.digest_from_include(self.generate())

    def test_rejects_oversize_and_empty_files_without_replacing_previous_pin(self):
        previous = b"previous pin\n"
        self.output.write_bytes(previous)
        for size in (0, MAX_FILE_BYTES + 1):
            with self.subTest(size=size):
                with self.kernel.open("wb") as source:
                    source.truncate(size)
                result = self.run_generator()
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn("file must be 1 to 16777216 bytes", result.stderr)
                self.assertEqual(self.output.read_bytes(), previous)
                self.assertCountEqual(self.directory.iterdir(), (self.kernel, self.output))


if __name__ == "__main__":
    unittest.main()
