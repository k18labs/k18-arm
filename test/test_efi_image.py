import hashlib
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile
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

    def test_direct_image_target_preserves_image_on_payload_rejection(self):
        with tempfile.TemporaryDirectory(prefix="k18-image-budget-") as temporary:
            build = Path(temporary)
            kernel = build / "KERNEL.ELF"
            image = build / "k18-arm.img"
            identity = build / "budget-identity.bin"
            make = ["make", "--no-print-directory", f"BUILD={build}", f"IDENTITY={identity}"]
            subprocess.run([*make, kernel], check=True, capture_output=True)
            identity.write_bytes(b"i" * (17999 - kernel.stat().st_size))

            result = subprocess.run([*make, image], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(
                subprocess.check_output(["mtype", "-i", image, "::/IDENTITY.BIN"]),
                identity.read_bytes(),
            )
            previous = hashlib.sha256(image.read_bytes()).digest()

            with identity.open("ab") as stream:
                stream.write(b"x")
            result = subprocess.run([*make, image], capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("System payload must be strictly below 18,000 bytes", result.stderr)
            self.assertEqual(hashlib.sha256(image.read_bytes()).digest(), previous)

    def test_loader_elf_and_stale_map_fixtures(self):
        subprocess.run([BUILD / "test_loader", BUILD / "KERNEL.ELF"], check=True)


if __name__ == "__main__":
    unittest.main()
