import json
import os
from pathlib import Path
from runpy import run_path
import subprocess
import sys
import tempfile
import textwrap
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from tools.check_kernel_elf import ElfError, ElfLayout, check_kernel_elf


ROOT = Path(__file__).resolve().parents[1]
GENERATOR = ROOT / "tools/mk_elf_validate_fixtures.py"
RUNNER = ROOT / "tools/qemu_elf_validate_smoke.py"
PASS = "K18 ARM ELF validator PASS"
FAIL = "K18 ARM ELF validator FAIL"


class FixtureTests(unittest.TestCase):
    def test_guest_cases_match_host_contract_and_fixed_size_limits(self):
        from tools.mk_elf_validate_fixtures import fixtures

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "fixture"
            cases = {case.name: case for case in fixtures()}
            self.assertEqual(len(cases["file_at_limit"].data), 16 * 1024**2)
            self.assertEqual(len(cases["file_over_limit"].data), 16 * 1024**2 + 1)
            self.assertEqual(cases["span_at_limit"].layout.load_span, 32 * 1024**2)
            self.assertEqual(cases["discontiguous"].layout, ElfLayout(0x4000, 0x4000, 4, 64, 2))
            self.assertEqual(cases["all_32_loads"].layout, ElfLayout(0, 32 * 4096, 0x4000, 64, 32))
            for name, case in cases.items():
                with self.subTest(case=name):
                    path.write_bytes(case.data)
                    if case.layout is None:
                        with self.assertRaises(ElfError):
                            check_kernel_elf(path)
                    else:
                        self.assertEqual(check_kernel_elf(path), case.layout)

    def test_generator_produces_reproducible_include(self):
        with tempfile.TemporaryDirectory() as directory:
            outputs = []
            for name in ("first", "second"):
                path = Path(directory) / name / "fixtures.inc"
                result = subprocess.run([sys.executable, GENERATOR, "--output", path],
                                        capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                outputs.append(path.read_bytes())
            self.assertTrue(outputs[0])
            self.assertEqual(*outputs)


class RunnerTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        image = root / "validator.efi"
        code = root / "code.fd"
        variables = root / "vars.fd"
        image.write_bytes(b"test EFI")
        code.touch()
        variables.write_bytes(b"vars")
        self.fake_qemu = root / "qemu"
        self.fake_qemu.write_text(textwrap.dedent("""\
            #!/usr/bin/env python3
            import json, os, sys, time
            from pathlib import Path
            disk = Path(next(arg.split("file=fat:")[1] for arg in sys.argv if "file=fat:" in arg))
            assert [p.relative_to(disk).as_posix() for p in disk.rglob("*") if p.is_file()] == [
                "EFI/BOOT/BOOTAA64.EFI"]
            assert (disk / "EFI/BOOT/BOOTAA64.EFI").read_bytes() == b"test EFI"
            print(os.environ["SERIAL"], end="", flush=True)
            for fragment in json.loads(os.environ["LATER"]):
                time.sleep(0.05)
                print(fragment, end="", flush=True)
            if os.environ["STALL"] == "1":
                time.sleep(10)
            sys.exit(9)
        """))
        self.fake_qemu.chmod(0o755)
        self.command = [sys.executable, RUNNER, "--efi", image, "--qemu", self.fake_qemu,
                        "--firmware-code", code, "--firmware-vars", variables, "--timeout", "0.5"]

    def boot(self, output, stall=True, later=()):
        return subprocess.run(self.command, text=True, capture_output=True, timeout=5,
                              env={**os.environ, "SERIAL": output, "STALL": str(int(stall)),
                                   "LATER": json.dumps(later)})

    def test_boot_stages_only_the_efi_and_accepts_a_complete_marker(self):
        result = self.boot(f"booting\r\n\x1b[32m{PASS}\x1b[0m\r\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(PASS, result.stdout)

    def test_explicit_failure_includes_case_and_overrides_success(self):
        result = self.boot(f"case: page_overlap\r\n{FAIL}\r\n{PASS}\r\n")
        self.assertEqual(result.returncode, 1)
        self.assertIn(FAIL, result.stderr)
        self.assertIn("page_overlap", result.stderr)

    def test_missing_or_inexact_pass_times_out(self):
        for output in ("", "booting\r\n", f"x{PASS}\n", f"{PASS}x\n", PASS):
            with self.subTest(output=output):
                result = self.boot(output)
                self.assertEqual(result.returncode, 1)
                self.assertIn("timed out", result.stderr)
                self.assertIn(PASS, result.stderr)

    def test_early_process_exit_is_reported(self):
        result = self.boot("booting\n", stall=False)
        self.assertEqual(result.returncode, 1)
        self.assertIn("exited", result.stderr)
        self.assertIn(PASS, result.stderr)

    def test_observes_fragmented_failure_after_pass(self):
        for ending in ("\r\n", ""):
            with self.subTest(ending=ending):
                result = self.boot(f"{PASS}\r\n", later=(FAIL[:8], FAIL[8:] + ending))
                self.assertEqual(result.returncode, 1)
                self.assertIn(FAIL, result.stderr)

    def test_rejects_duplicate_pass(self):
        for first, later in ((f"{PASS}\n{PASS}\n", ()), (f"{PASS}\n", (PASS + "\n",)),
                             (f"{PASS}\n", (PASS,))):
            with self.subTest(first=first, later=later):
                result = self.boot(first, later=later)
                self.assertEqual(result.returncode, 1)
                self.assertIn("duplicate", result.stderr)

    def test_rejects_exit_after_pass(self):
        result = self.boot(f"{PASS}\n", later=("returning\n",), stall=False)
        self.assertEqual(result.returncode, 1)
        self.assertIn("exited", result.stderr)

    def test_drains_bytes_already_queued_at_cutoff(self):
        with patch.object(sys, "path", [str(RUNNER.parent), *sys.path]):
            read_result = run_path(str(RUNNER))["read_result"]
        pass_line = (PASS + "\n").encode()
        for marker, reason in ((FAIL, "validator failed"), (PASS, "duplicate")):
            with self.subTest(marker=marker):
                reader, writer = os.pipe()
                with os.fdopen(reader, "rb") as stream, os.fdopen(writer, "wb", buffering=0) as out:
                    # All bytes precede the deadline. Short pipe reads leave two reads'
                    # worth of ordinary output, then an unterminated marker, behind PASS.
                    out.write(pass_line + b"x\n" * len(pass_line) + marker.encode())
                    process = SimpleNamespace(stdout=stream, poll=lambda: None)
                    ticks = iter((0.0, 0.5))
                    read = os.read
                    with patch("time.monotonic", side_effect=lambda: next(ticks, 1.0)), \
                         patch("os.read", side_effect=lambda fd, n: read(fd, min(n, len(pass_line)))):
                        with self.assertRaisesRegex(RuntimeError, reason):
                            read_result(process, timeout=1)


if __name__ == "__main__":
    unittest.main()
