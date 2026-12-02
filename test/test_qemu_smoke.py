from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


REPORT = (
    b"K18 ARM timer verified\r\n"
    b"K18 ARM W^X map verified\r\n"
    b"K18 ARM terminal fault ESR=00000000f2000019 "
    b"ELR=000000004ea575a4 FAR=0000000000000000\r\n"
)


class QemuSmokeHarnessTests(unittest.TestCase):
    def run_fake_qemu_crypto(self, output):
        script = "\n".join((
            "#!/usr/bin/env python3",
            "import os, time",
            f"os.write(1, {output!r})",
            "time.sleep(5)",
        ))
        harness = Path(__file__).parents[1] / "tools" / "qemu-smoke.py"
        with tempfile.TemporaryDirectory(prefix="k18-qemu-crypto-test-") as temp:
            root = Path(temp)
            fake_qemu = root / "fake-qemu"
            fake_qemu.write_text(script, encoding="utf-8")
            fake_qemu.chmod(fake_qemu.stat().st_mode | 0o111)
            image, firmware, variables = (root / name for name in ("image", "firmware", "vars"))
            for path in (image, firmware, variables):
                path.write_bytes(b"fixture")
            return subprocess.run(
                [sys.executable, str(harness), str(image), "--qemu", str(fake_qemu),
                 "--firmware", str(firmware), "--variables", str(variables),
                 "--crypto-test", "--require-rndr", "--timeout", "2"],
                capture_output=True, text=True, timeout=4,
            )

    def run_fake_qemu(self, *writes):
        script = "\n".join((
            "#!/usr/bin/env python3",
            "import os, time",
            f"for data in {writes!r}:",
            "    os.write(1, data)",
            "    time.sleep(0.05)",
            "time.sleep(5)",
        ))
        harness = Path(__file__).parents[1] / "tools" / "qemu-smoke.py"
        with tempfile.TemporaryDirectory(prefix="k18-qemu-harness-test-") as temp:
            root = Path(temp)
            fake_qemu = root / "fake-qemu"
            fake_qemu.write_text(script, encoding="utf-8")
            fake_qemu.chmod(fake_qemu.stat().st_mode | 0o111)
            image, firmware, variables = (root / name for name in ("image", "firmware", "vars"))
            for path in (image, firmware, variables):
                path.write_bytes(b"fixture")
            return subprocess.run(
                [sys.executable, str(harness), str(image), "--qemu", str(fake_qemu),
                 "--firmware", str(firmware), "--variables", str(variables),
                 "--terminal-fault", "--timeout", "2", "--fault-observe-seconds", "0.5"],
                capture_output=True, text=True, timeout=4,
            )

    def test_repeated_terminal_fault_report_fails_halt_observation(self):
        result = self.run_fake_qemu(REPORT, REPORT)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("repeated terminal-fault report", result.stderr)

    def test_coalesced_fault_report_and_continuation_fail(self):
        result = self.run_fake_qemu(REPORT + b"K18 ARM terminal fault continued\r\n")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("continuation", result.stderr)

    def test_coalesced_fault_report_and_extra_line_fail(self):
        result = self.run_fake_qemu(REPORT + b"unexpected serial line\r\n")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("unexpected serial output", result.stderr)

    def test_crypto_smoke_requires_rndr_execution_marker(self):
        output = (
            b"K18 ARM timer verified\r\n"
            b"K18 ARM W^X map verified\r\n"
            b"K18 ARM crypto RNDR verified\r\n"
            b"K18 ARM crypto verified\r\n"
        )
        result = self.run_fake_qemu_crypto(output)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_crypto_smoke_rejects_injected_rng_without_rndr_marker(self):
        output = (
            b"K18 ARM timer verified\r\n"
            b"K18 ARM W^X map verified\r\n"
            b"K18 ARM crypto verified\r\n"
        )
        result = self.run_fake_qemu_crypto(output)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("RNDR verification", result.stderr)


if __name__ == "__main__":
    unittest.main()
