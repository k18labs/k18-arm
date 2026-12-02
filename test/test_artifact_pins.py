import hashlib
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools import artifact_pins, kernel_pack, mkdisk


class ArtifactPinTests(unittest.TestCase):
    def test_header_contains_exact_sha256_pins_for_each_artifact(self):
        kernel = b"packed K18 kernel\x00"
        site = b"packed site\x00"
        identity = b"identity secret\x00"
        header = artifact_pins.render_header(kernel, site, identity)
        self.assertIn(artifact_pins.c_array("k18_kernel_sha256", hashlib.sha256(kernel).digest()), header)
        self.assertIn(artifact_pins.c_array("k18_site_sha256", hashlib.sha256(site).digest()), header)
        self.assertIn(artifact_pins.c_array("k18_identity_sha256", hashlib.sha256(identity).digest()), header)

    def test_header_changes_when_any_artifact_changes(self):
        kernel, site, identity = b"kernel", b"site", b"identity"
        original = artifact_pins.render_header(kernel, site, identity)
        self.assertNotEqual(original, artifact_pins.render_header(kernel + b"!", site, identity))
        self.assertNotEqual(original, artifact_pins.render_header(kernel, site + b"!", identity))
        self.assertNotEqual(original, artifact_pins.render_header(kernel, site, identity + b"!"))

    def test_empty_artifact_is_rejected(self):
        with self.assertRaises(ValueError):
            artifact_pins.render_header(b"", b"site", b"identity")

    def test_disk_builder_rejects_inputs_that_changed_after_pinning(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            efi = root / "BOOTAA64.EFI"
            kernel = root / "KERNEL.KZ"
            site = root / "SITE.BIN"
            identity = root / "IDENTITY.BIN"
            pins = root / "artifact_pins.h"
            efi.write_bytes(b"loader")
            kernel.write_bytes(kernel_pack.pack(b"kernel image"))
            site.write_bytes(b"original site")
            identity.write_bytes(b"identity")
            pins.write_text(artifact_pins.render_header(
                kernel.read_bytes(), site.read_bytes(), identity.read_bytes()), encoding="ascii")
            site.write_bytes(b"tampered site")
            with self.assertRaisesRegex(SystemExit, "changed after sealed EFI pins"):
                mkdisk.build_disk(root / "disk.img", efi, kernel, site, identity,
                                  kernel_is_packed=True, pins_header=pins)

    def test_prepacked_kernel_is_preserved_byte_for_byte(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "KERNEL.KZ"
            packed = kernel_pack.pack(b"kernel image" * 32)
            path.write_bytes(packed)
            self.assertEqual(mkdisk.packed_kernel(path, already_packed=True), (None, packed))


if __name__ == "__main__":
    unittest.main()
