from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


class AssemblyLinkTests(unittest.TestCase):
    def run_guard(self, *, extra_inputs=(), extra_symbol=False):
        with tempfile.TemporaryDirectory() as directory:
            build = Path(directory)
            response = build / "BOOTAA64.rsp"
            response.write_text("".join(
                f'"{build / name}"\n' for name in ("uefi_smoke.obj", *extra_inputs)
            ))
            link_map = build / "BOOTAA64.map"
            symbols = (
                " Address         Publics by Value              Rva+Base      Lib:Object\n"
                " 0001:00000000   efi_main                      140001000     uefi_smoke.obj\n"
            )
            if extra_symbol:
                symbols += " 0001:00000010   unexpected                    140001010     extra.obj\n"
            link_map.write_text(symbols)
            return subprocess.run(
                [sys.executable, ROOT / "tools/check_assembly_only.py", "--response-file", response,
                 "--map", link_map, "--source", ROOT / "src/arm64/uefi_smoke.S"],
                capture_output=True, text=True,
            )

    def test_check_assembly_only_rejects_unlisted_object(self):
        result = self.run_guard(extra_symbol=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("extra.obj", result.stderr)

    def test_check_assembly_only_rejects_unlisted_object_without_map_symbol(self):
        result = self.run_guard(extra_inputs=["extra.obj"])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("extra.obj", result.stderr)

    def test_rejects_repeated_object_and_foreign_path_with_same_basename(self):
        for name in ("uefi_smoke.obj", "foreign/uefi_smoke.obj"):
            with self.subTest(name=name):
                result = self.run_guard(extra_inputs=[name])
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(name, result.stderr)
