import os
from pathlib import Path
import subprocess
import unittest


class MmuLayoutTests(unittest.TestCase):
    def test_elf_load_segments_never_combine_write_and_execute(self):
        readelf = os.environ.get("READELF", "llvm-readelf")
        image = Path(os.environ.get("BUILD_DIR", "build")) / "KERNEL.ELF"
        result = subprocess.run([readelf, "-lW", image], check=True, text=True, capture_output=True)
        loads = [line for line in result.stdout.splitlines() if line.lstrip().startswith("LOAD ")]
        self.assertGreaterEqual(len(loads), 3)
        for line in loads:
            fields = line.split()
            flags = fields[6:-1]
            self.assertFalse("W" in flags and "E" in flags, line)

    def test_required_kernel_sections_are_present_and_page_separated(self):
        readelf = os.environ.get("READELF", "llvm-readelf")
        image = Path(os.environ.get("BUILD_DIR", "build")) / "KERNEL.ELF"
        result = subprocess.run([readelf, "-SW", image], check=True, text=True, capture_output=True)
        sections = {}
        for line in result.stdout.splitlines():
            fields = line.split()
            if len(fields) > 6 and fields[0] == "[" and fields[2] in {".text", ".rodata", ".data"}:
                sections[fields[2]] = int(fields[4], 16)
        self.assertEqual(set(sections), {".text", ".rodata", ".data"})
        self.assertEqual(sections[".rodata"] % 4096, 0)
        self.assertEqual(sections[".data"] % 4096, 0)


if __name__ == "__main__":
    unittest.main()
