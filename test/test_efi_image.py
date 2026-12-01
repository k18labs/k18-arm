import os
from pathlib import Path
import re
import struct
import subprocess
import unittest


BUILD = Path(os.environ.get("BUILD_DIR", "build"))


class EfiImageTests(unittest.TestCase):
    def test_pe_is_aarch64_efi_application(self):
        image = (BUILD / "BOOTAA64.EFI").read_bytes()
        self.assertEqual(image[:2], b"MZ")
        pe, = struct.unpack_from("<I", image, 0x3C)
        self.assertEqual(image[pe:pe + 4], b"PE\0\0")
        self.assertEqual(struct.unpack_from("<H", image, pe + 4)[0], 0xAA64)
        self.assertEqual(struct.unpack_from("<H", image, pe + 24)[0], 0x20B)
        self.assertEqual(struct.unpack_from("<H", image, pe + 24 + 68)[0], 10)

    def test_kernel_abi_and_relocations(self):
        result = subprocess.check_output(
            [os.environ.get("READELF", "llvm-readelf"), "-hdsrW", BUILD / "KERNEL.ELF"],
            text=True,
        )
        self.assertRegex(result, r"Class:\s+ELF64")
        self.assertRegex(result, r"Data:\s+.*little endian")
        self.assertRegex(result, r"Type:\s+DYN")
        self.assertRegex(result, r"Machine:\s+AArch64")
        self.assertNotIn("(NEEDED)", result)
        self.assertNotRegex(result, r"\bUND[ \t]+\S")
        entry = re.search(r"Entry point address:\s+(0x[0-9a-fA-F]+)", result)
        symbol = re.search(r"^\s*\d+:\s*([0-9a-fA-F]+)\s+\d+\s+FUNC\b.* kernel_entry$", result, re.MULTILINE)
        self.assertIsNotNone(entry)
        self.assertIsNotNone(symbol)
        self.assertEqual(int(entry[1], 16), int(symbol[1], 16))
        self.assertIn("kernel_main", result)
        self.assertEqual(
            {word for word in result.split() if word.startswith("R_AARCH64_")},
            {"R_AARCH64_RELATIVE"},
        )

    def test_fat_contains_exact_boot_inputs(self):
        files = {
            "::/EFI/BOOT/BOOTAA64.EFI": BUILD / "BOOTAA64.EFI",
            "::/KERNEL.ELF": BUILD / "KERNEL.ELF",
            "::/SITE.BIN": Path(os.environ.get("SITE", BUILD / "SITE.BIN")),
            "::/IDENTITY.BIN": Path(os.environ.get("IDENTITY", BUILD / "IDENTITY.BIN")),
        }
        for fat_path, source in files.items():
            with self.subTest(fat_path=fat_path):
                data = subprocess.check_output(
                    ["mtype", "-i", BUILD / "k18-arm.img", fat_path],
                )
                self.assertEqual(data, source.read_bytes())

    def test_loader_elf_and_stale_map_fixtures(self):
        subprocess.run([BUILD / "test_loader", BUILD / "KERNEL.ELF"], check=True)


if __name__ == "__main__":
    unittest.main()
