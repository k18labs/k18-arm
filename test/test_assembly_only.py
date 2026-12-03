from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


class AssemblyLinkTests(unittest.TestCase):
    def test_check_assembly_only_rejects_unlisted_object(self):
        with tempfile.TemporaryDirectory() as directory:
            link_map = Path(directory) / "smoke.map"
            link_map.write_text(
                " Address         Publics by Value              Rva+Base      Lib:Object\n"
                " 0001:00000000   efi_main                      140001000     uefi_smoke.obj\n"
                " 0001:00000010   unexpected                    140001010     extra.obj\n"
            )
            result = subprocess.run(
                [sys.executable, ROOT / "tools/check_assembly_only.py", "--map", link_map,
                 "--source", ROOT / "src/arm64/uefi_smoke.S", "--object", "build/uefi_smoke.obj"],
                capture_output=True, text=True,
            )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("extra.obj", result.stderr)
