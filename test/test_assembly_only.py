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
                f'"{build / name}"\n' for name in (
                    "sha256.obj", "elf_validate.obj", "uefi_handoff.obj", *extra_inputs
                )
            ))
            link_map = build / "BOOTAA64.map"
            symbols = (
                " Address         Publics by Value              Rva+Base      Lib:Object\n"
                " 0001:00000000   efi_main                      140001000     sha256.obj\n"
                " 0001:00000010   arm_sha256_digest             140001010     sha256.obj\n"
                " 0001:00000020   k18_elf_validate              140001020     elf_validate.obj\n"
                " 0001:00000030   efi_main_loader               140001030     uefi_handoff.obj\n"
            )
            if extra_symbol:
                symbols += " 0001:00000010   unexpected                    140001010     extra.obj\n"
            link_map.write_text(symbols)
            return subprocess.run(
                [sys.executable, ROOT / "tools/check_assembly_only.py", "--response-file", response,
                 "--map", link_map,
                 "--source", ROOT / "src/arm64/sha256.S",
                 "--source", ROOT / "src/arm64/elf_validate.S",
                 "--source", ROOT / "src/arm64/uefi_handoff.S"],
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
        for name in ("sha256.obj", "foreign/sha256.obj"):
            with self.subTest(name=name):
                result = self.run_guard(extra_inputs=[name])
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(name, result.stderr)

    def run_elf_guard(self, *, extra_origin=None, missing=None, extra_response=None):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            objects = [root / name for name in ("kernel_entry.o", "exception_vectors.o", "pl011_diag.o")]
            response = root / "KERNEL.rsp"
            if extra_response == "duplicate-first":
                extras = [objects[0]]
            else:
                extras = extra_response if isinstance(extra_response, (tuple, list)) else [extra_response]
            response_objects = [*objects, *(Path(obj) for obj in extras if obj is not None)]
            response.write_text("".join(f'"{obj}"\n' for obj in response_objects))
            lines = [f"  1000 1000 100 {obj}:(.text)" for obj in objects
                     if missing != obj.name]
            if extra_origin is not None:
                lines.append(f"  2000 2000 100 {extra_origin}:(.text)")
            link_map = root / "kernel.map"
            link_map.write_text("VMA LMA Size Input\n" + "\n".join(lines) + "\n")
            return subprocess.run(
                [sys.executable, ROOT / "tools/check_assembly_only.py", "--elf-map", link_map,
                 "--elf-response", response,
                 *(argument for obj in objects for argument in ("--object", obj))],
                capture_output=True, text=True,
            )

    def test_elf_map_accepts_only_declared_assembly_objects(self):
        self.assertEqual(self.run_elf_guard().returncode, 0)

    def test_elf_map_rejects_foreign_input_and_missing_object(self):
        result = self.run_elf_guard(extra_origin="runtime.o")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("runtime.o", result.stderr)

        result = self.run_elf_guard(missing="kernel_entry.o")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("kernel_entry.o", result.stderr)

    def test_elf_response_rejects_unexpected_object_without_map_symbol(self):
        result = self.run_elf_guard(extra_response="runtime.o")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("unlisted link input", result.stderr)
        self.assertIn("runtime.o", result.stderr)

    def test_elf_response_rejects_duplicate_and_foreign_path(self):
        duplicate = self.run_elf_guard(extra_response="duplicate-first")
        self.assertNotEqual(duplicate.returncode, 0)
        self.assertIn("duplicate link input", duplicate.stderr)

        foreign = self.run_elf_guard(extra_response="foreign/kernel_entry.o")
        self.assertNotEqual(foreign.returncode, 0)
        self.assertIn("unlisted link input", foreign.stderr)
        self.assertIn("foreign", foreign.stderr)
