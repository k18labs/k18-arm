import os
from pathlib import Path
import subprocess
import unittest


class MmuLayoutTests(unittest.TestCase):
    @staticmethod
    def _load_segment_is_wx(line):
        fields = line.split()
        flags = "".join(fields[6:-1])
        return "W" in flags and ("E" in flags or "X" in flags)

    def test_elf_load_segments_never_combine_write_and_execute(self):
        readelf = os.environ.get("READELF", "llvm-readelf")
        image = Path(os.environ.get("BUILD_DIR", "build")) / "KERNEL.ELF"
        result = subprocess.run([readelf, "-lW", image], check=True, text=True, capture_output=True)
        loads = [line for line in result.stdout.splitlines() if line.lstrip().startswith("LOAD ")]
        self.assertGreaterEqual(len(loads), 3)
        for line in loads:
            self.assertFalse(self._load_segment_is_wx(line), line)

    def test_wx_flag_parser_rejects_compact_and_separate_flags(self):
        compact = "LOAD 0x0 0x0 0x0 0x10 0x10 RWE 0x1000"
        separate = "LOAD 0x0 0x0 0x0 0x10 0x10 R W E 0x1000"
        readonly_executable = "LOAD 0x0 0x0 0x0 0x10 0x10 R E 0x1000"
        self.assertTrue(self._load_segment_is_wx(compact))
        self.assertTrue(self._load_segment_is_wx(separate))
        self.assertFalse(self._load_segment_is_wx(readonly_executable))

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
