import hashlib
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile
import unittest

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.kernel_pack import pack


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
            "::/KERNEL.KZ": pack((BUILD / "KERNEL.ELF").read_bytes()),
            "::/SITE.BIN": Path(os.environ.get("SITE", BUILD / "SITE.BIN")),
            "::/IDENTITY.BIN": Path(os.environ.get("IDENTITY", BUILD / "IDENTITY.BIN")),
        }
        for fat_path, source in files.items():
            with self.subTest(fat_path=fat_path):
                data = subprocess.check_output(
                    ["mtype", "-i", BUILD / "k18-arm.img", fat_path],
                )
                expected = source if isinstance(source, bytes) else source.read_bytes()
                self.assertEqual(data, expected)
        result = subprocess.run(
            ["mtype", "-i", BUILD / "k18-arm.img", "::/KERNEL.ELF"],
            capture_output=True,
        )
        self.assertNotEqual(result.returncode, 0, "raw ELF must not be stored on release image")

    def test_direct_image_target_reports_and_allows_payload_above_legacy_budget(self):
        with tempfile.TemporaryDirectory(prefix="k18-image-budget-") as temporary:
            build = Path(temporary)
            kernel = build / "KERNEL.ELF"
            image = build / "k18-arm.img"
            identity = build / "identity.bin"
            make = ["make", "--no-print-directory", f"BUILD={build}", f"IDENTITY={identity}"]
            subprocess.run([*make, kernel], check=True, capture_output=True)
            # Keep identity small and make the packed kernel itself exceed 18 KB.
            # The image builder must report the size without silently dropping features.
            kernel_bytes = b"".join(hashlib.sha256(i.to_bytes(4, "little")).digest()
                                    for i in range(1024))[:24000]
            kernel.write_bytes(kernel_bytes)
            identity_data = (b"K18ID1\0\0" + b"\x01" * 32 + (3).to_bytes(4, "big") + b"\0\0\0")
            identity.write_bytes(identity_data)
            result = subprocess.run([*make, image], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            measured = re.search(r"System payload (\d+) bytes", result.stdout)
            self.assertIsNotNone(measured, result.stdout)
            self.assertGreater(int(measured[1]), 18000)
            self.assertEqual(
                subprocess.check_output(["mtype", "-i", image, "::/IDENTITY.BIN"]),
                identity_data,
            )

    def test_loader_elf_and_stale_map_fixtures(self):
        kernel = BUILD / "KERNEL.ELF"
        site = Path(os.environ.get("SITE", BUILD / "SITE.BIN"))
        identity = Path(os.environ.get("IDENTITY", BUILD / "IDENTITY.BIN"))
        with tempfile.TemporaryDirectory(prefix="k18-packed-kernel-") as temporary:
            packed = Path(temporary) / "KERNEL.KZ"
            packed.write_bytes(pack(kernel.read_bytes()))
            subprocess.run([BUILD / "test_loader", kernel, packed, site, identity], check=True)


if __name__ == "__main__":
    unittest.main()
