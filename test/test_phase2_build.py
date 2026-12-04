"""Contract tests for the reusable Phase 2 assembly image builder."""

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
BUILDER = ROOT / "tools/build_phase2_variant.py"


class Phase2BuildTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        required = ("clang", "lld-link", "ld.lld", "llvm-readobj")
        missing = [tool for tool in required if shutil.which(tool) is None]
        if missing:
            raise unittest.SkipTest("missing build tools: " + ", ".join(missing))

    def setUp(self):
        (ROOT / "build").mkdir(exist_ok=True)
        self.temp = tempfile.TemporaryDirectory(dir=ROOT / "build")
        self.addCleanup(self.temp.cleanup)
        self.tmp = Path(self.temp.name)
        self.fixture = self.tmp / "fixture"
        self.fixture.mkdir()
        self.outroot = ROOT / "build/phase2" / ("test-" + self.tmp.name.split(os.sep)[-1])
        self.addCleanup(shutil.rmtree, self.outroot, True)
        (self.fixture / "kernel.S").write_text(
            '.section .text.entry,"ax"\n.global kernel_entry\nkernel_entry:\n  b .\n', encoding="ascii")
        (self.fixture / "efi.S").write_text(
            '.text\n.global efi_main\nefi_main:\n  .include "kernel_pin.inc"\n  mov w0, #0\n  ret\n',
            encoding="ascii")
        (self.fixture / "parser.S").write_text(
            '.text\n.global efi_main\nefi_main:\n  mov w0, #0\n  ret\n', encoding="ascii")
        self.kernel_linker = self.fixture / "kernel.ld"
        self.kernel_linker.write_text(
            'OUTPUT_ARCH(aarch64)\nENTRY(kernel_entry)\nPHDRS { text PT_LOAD FLAGS(5); }\n'
            'SECTIONS { . = 0x1000; .text : { *(.text .text.*) } :text }\n', encoding="ascii")

    def manifest(self, name, **overrides):
        rel = lambda path: Path(path).resolve().relative_to(ROOT).as_posix()
        data = {
            "kind": "efi-kernel", "efi_sources": [rel(self.fixture / "efi.S")],
            "kernel_sources": [rel(self.fixture / "kernel.S")],
            "efi_entry": "efi_main", "kernel_entry": "kernel_entry", "defines": [],
            "include_paths": [rel(self.fixture)], "kernel_linker_script": rel(self.kernel_linker),
        }
        data.update(overrides)
        path = self.fixture / (name + ".json")
        path.write_text(json.dumps(data), encoding="utf-8")
        return path

    def run_builder(self, manifest, out=None):
        return subprocess.run([sys.executable, str(BUILDER), "--manifest", str(manifest),
                               "--out", str(out or self.outroot)], capture_output=True,
                              text=True, timeout=60, cwd=ROOT)

    def test_supports_all_three_manifest_kinds(self):
        cases = (
            ("efi-only", {"efi_sources": [self.fixture.relative_to(ROOT).as_posix() + "/parser.S"], "kernel_sources": [],
                           "kernel_entry": None, "kernel_linker_script": None}),
            ("kernel-only", {"efi_sources": [], "efi_entry": None}),
            ("efi-kernel", {}),
        )
        for index, (kind, overrides) in enumerate(cases):
            with self.subTest(kind=kind):
                manifest = self.manifest("mode" + str(index), kind=kind, **overrides)
                result = self.run_builder(manifest, self.outroot / kind)
                self.assertEqual(result.returncode, 0, result.stderr)
                if kind != "kernel-only":
                    self.assertTrue((self.outroot / kind / "BOOTAA64.EFI").is_file())
                if kind != "efi-only":
                    self.assertTrue((self.outroot / kind / "KERNEL.ELF").is_file())

    def test_rejects_duplicate_foreign_and_non_assembly_sources(self):
        bad_sources = (
            [self.fixture.relative_to(ROOT).as_posix() + "/kernel.S"] * 2,
            ["../outside.S"],
            [self.fixture.relative_to(ROOT).as_posix() + "/kernel.c"],
        )
        for index, sources in enumerate(bad_sources):
            with self.subTest(sources=sources):
                manifest = self.manifest("bad" + str(index), kernel_sources=sources)
                result = self.run_builder(manifest)
                self.assertNotEqual(result.returncode, 0)

    def test_rejects_manifest_path_escape_and_output_outside_phase2(self):
        outside_manifest = self.tmp / "outside.json"
        outside_manifest.write_text("{}", encoding="utf-8")
        result = self.run_builder(outside_manifest)
        self.assertNotEqual(result.returncode, 0)
        manifest = self.manifest("safe")
        result = self.run_builder(manifest, self.tmp / "escape")
        self.assertNotEqual(result.returncode, 0)

    def test_reports_missing_tool_without_traceback(self):
        manifest = self.manifest("missing-tool")
        env = dict(os.environ, CLANG="phase2-no-such-clang")
        result = subprocess.run([sys.executable, str(BUILDER), "--manifest", str(manifest),
                                 "--out", str(self.outroot)], capture_output=True, text=True,
                                timeout=30, cwd=ROOT, env=env)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("required tool not found: phase2-no-such-clang", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_rejects_symlinked_output_entries(self):
        manifest = self.manifest("symlink-output")
        self.outroot.mkdir(parents=True)
        external = self.tmp / "external.map"
        external.write_text("keep this file unchanged", encoding="ascii")
        try:
            (self.outroot / "kernel.map").symlink_to(external)
        except (OSError, NotImplementedError) as error:
            self.skipTest(f"symlinks unavailable: {error}")
        result = self.run_builder(manifest)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("must not contain symlinked entries", result.stderr)
        self.assertEqual(external.read_text(encoding="ascii"), "keep this file unchanged")

    def test_response_files_and_maps_have_exact_source_object_parity(self):
        result = self.run_builder(self.manifest("provenance"))
        self.assertEqual(result.returncode, 0, result.stderr)
        output = self.outroot
        for rsp, mapfile, obj in (("BOOTAA64.rsp", "BOOTAA64.map", "efi.obj"),
                                  ("KERNEL.rsp", "kernel.map", "kernel.o")):
            self.assertIn(obj, (output / rsp).read_text(encoding="utf-8"))
            self.assertTrue((output / mapfile).is_file())
        self.assertTrue((output / "kernel.readelf.txt").is_file())

    def test_efi_kernel_pin_is_generated_from_exact_built_kernel(self):
        result = self.run_builder(self.manifest("pin"))
        self.assertEqual(result.returncode, 0, result.stderr)
        kernel = (self.outroot / "KERNEL.ELF").read_bytes()
        pin = (self.outroot / "kernel_pin.inc").read_text(encoding="ascii")
        digest = hashlib.sha256(kernel).digest()
        actual = bytes(int(value, 16) for value in __import__("re").findall(r"0x([0-9a-f]{2})", pin))
        self.assertEqual(actual, digest)

    def test_separate_builds_have_deterministic_artifacts_and_metadata(self):
        manifest = self.manifest("determinism")
        first, second = self.outroot / "first", self.outroot / "second"
        for output in (first, second):
            result = self.run_builder(manifest, output)
            self.assertEqual(result.returncode, 0, result.stderr)
        names = ("BOOTAA64.EFI", "KERNEL.ELF", "BOOTAA64.rsp", "KERNEL.rsp",
                 "BOOTAA64.map", "kernel.map", "kernel_pin.inc")
        hashes = lambda directory: {name: hashlib.sha256((directory / name).read_bytes()).hexdigest()
                                    for name in names}
        self.assertEqual(hashes(first), hashes(second))


if __name__ == "__main__":
    unittest.main()
