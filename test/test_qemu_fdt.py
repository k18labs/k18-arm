import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import textwrap
import unittest

ROOT = Path(__file__).resolve().parents[1]
RUNNER = ROOT / "tools/qemu_fdt_smoke.py"
PASS = "K18 ARM FDT validator PASS"
FAIL = "K18 ARM FDT validator FAIL"


class QemuRunnerTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.image = root / "image.efi"
        self.code = root / "code.fd"
        self.variables = root / "vars.fd"
        self.image.write_bytes(b"efi test")
        self.code.touch()
        self.variables.write_bytes(b"vars")
        self.fake = root / "qemu"
        self.fake.write_text(textwrap.dedent("""\
            #!/usr/bin/env python3
            import json, os, sys, time
            from pathlib import Path
            disk = Path(next(arg.split("file=fat:")[1] for arg in sys.argv if "file=fat:" in arg))
            files = [p.relative_to(disk).as_posix() for p in disk.rglob("*") if p.is_file()]
            assert files == ["EFI/BOOT/BOOTAA64.EFI"]
            assert (disk / "EFI/BOOT/BOOTAA64.EFI").read_bytes() == b"efi test"
            print(os.environ["SERIAL"], end="", flush=True)
            for part in json.loads(os.environ["LATER"]):
                time.sleep(0.04)
                print(part, end="", flush=True)
            if os.environ["STALL"] == "1":
                time.sleep(5)
            sys.exit(8)
        """))
        self.fake.chmod(0o755)
        self.command = [sys.executable, RUNNER, "--efi", self.image, "--qemu", self.fake,
                        "--firmware-code", self.code, "--firmware-vars", self.variables,
                        "--timeout", "0.35"]

    def run_serial(self, serial, *, later=(), stall=True):
        env = {**os.environ, "SERIAL": serial, "LATER": json.dumps(later), "STALL": str(int(stall))}
        return subprocess.run(self.command, text=True, capture_output=True, timeout=4, env=env)

    def test_accepts_one_complete_marker_and_stages_only_efi(self):
        result = self.run_serial(f"boot\r\n\x1b[32m{PASS}\x1b[0m\r\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(PASS, result.stdout)

    def test_failure_overrides_pass_and_reports_failure(self):
        result = self.run_serial(f"{PASS}\n{FAIL}\n")
        self.assertEqual(result.returncode, 1)
        self.assertIn(FAIL, result.stderr)

    def test_requires_exact_complete_pass_and_live_qemu(self):
        for serial, stall in (("", True), (PASS, True), ("x" + PASS + "\n", True),
                              (PASS + "x\n", True), (PASS + "\n", False)):
            with self.subTest(serial=serial, stall=stall):
                result = self.run_serial(serial, stall=stall)
                self.assertEqual(result.returncode, 1)

    def test_duplicate_or_late_failure_invalidates_pass(self):
        cases = ((f"{PASS}\n{PASS}\n", ()),
                 (f"{PASS}\n", (FAIL + "\n",)),
                 (f"{PASS}\n", (FAIL[:9], FAIL[9:] + "\n")))
        for serial, later in cases:
            with self.subTest(serial=serial, later=later):
                result = self.run_serial(serial, later=later)
                self.assertEqual(result.returncode, 1)


if __name__ == "__main__":
    unittest.main()
