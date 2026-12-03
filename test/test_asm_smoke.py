import os
from pathlib import Path
import re
from runpy import run_path
import shlex
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
HARNESS = ROOT / "tools/qemu_asm_smoke.py"
MARKERS = (
    "K18 ARM UEFI entry",
    "K18 ARM kernel SHA-256 pin verified",
    "K18 ARM kernel ELF loaded",
    "K18 ARM kernel entry v1",
    "K18 ARM diagnostic UART ready",
)
FAULT_MARKER = "K18 ARM terminal fault"

FAKE_QEMU = """#!/usr/bin/env python3
import os
from pathlib import Path
import sys
import time

Path(os.environ['FAKE_QEMU_PID']).write_text(str(os.getpid()))
mode = os.environ['FAKE_QEMU_MODE']
if mode == 'verify-stage':
    disk_arg, = (arg for arg in sys.argv if 'file=fat:' in arg)
    disk = Path(disk_arg.split('file=fat:', 1)[1].replace(',,', ','))
    assert (disk / 'EFI/BOOT/BOOTAA64.EFI').read_bytes() == b'test EFI'
    assert (disk / 'KERNEL.ELF').read_bytes() == b'test ELF'
    print('staged EFI and ELF verified', flush=True)
    Path(os.environ['FAKE_QEMU_DISK']).write_text(str(disk))
sys.stdout.buffer.write(os.environ['FAKE_QEMU_OUTPUT'].encode())
sys.stdout.buffer.flush()
if mode == 'exit':
    sys.exit(9)
if mode == 'oversized':
    for _ in range(128):
        sys.stdout.buffer.write(b'x' * 4096)
        sys.stdout.buffer.flush()
if mode in ('late-output', 'late-fragment'):
    time.sleep(0.05)
    print(os.environ['FAKE_QEMU_LATE_OUTPUT'], end='' if mode == 'late-fragment' else '\\n', flush=True)
time.sleep(20)
"""


class AssemblySmokeTests(unittest.TestCase):
    def run_build_command(self, *command):
        result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return result.stdout

    def build_image(self, build):
        return self.run_build_command("make", "asm-smoke", f"BUILD={build}")

    def test_efi_image_has_arm64_efi_subsystem_and_entry(self):
        with tempfile.TemporaryDirectory() as directory:
            build = Path(directory)
            self.build_image(build)
            headers = self.run_build_command("llvm-readobj", "--file-headers", build / "BOOTAA64.EFI")
            self.assertRegex(headers, r"Machine: IMAGE_FILE_MACHINE_ARM64 \(0xAA64\)")
            self.assertRegex(headers, r"Subsystem: IMAGE_SUBSYSTEM_EFI_APPLICATION \(0xA\)")
            entry_rva = re.search(r"AddressOfEntryPoint: (0x[\da-f]+)", headers, re.IGNORECASE)
            self.assertIsNotNone(entry_rva, headers)
            self.assertGreater(int(entry_rva[1], 16), 0)
            link_map = (build / "BOOTAA64.map").read_text()
            entry = re.search(r"^\s*entry point at\s+(\w+:\w+)", link_map, re.MULTILINE)
            self.assertIsNotNone(entry, link_map)
            self.assertRegex(link_map, rf"(?m)^\s*{re.escape(entry[1])}\s+efi_main\s")

    def test_efi_image_has_no_c_runtime_or_imports(self):
        with tempfile.TemporaryDirectory() as directory:
            build = Path(directory)
            output = self.build_image(build)
            link_command = next((line for line in output.splitlines() if "/entry:efi_main" in line), "")
            arguments = shlex.split(link_command)
            response = build / "BOOTAA64.rsp"
            self.assertCountEqual(arguments[1:], [
                "/machine:arm64", "/subsystem:efi_application", "/entry:efi_main",
                "/nodefaultlib", "/timestamp:0", f"/map:{build / 'BOOTAA64.map'}",
                f"/out:{build / 'BOOTAA64.EFI'}", f"@{response}",
            ])
            expected_objects = {"uefi_smoke.obj", "kernel_smoke.obj"}
            self.assertCountEqual(
                shlex.split(response.read_text()), [str(build / name) for name in expected_objects]
            )
            link_map = (build / "BOOTAA64.map").read_text()
            self.assertEqual(set(re.findall(r"[\w.-]+\.obj\b", link_map)), expected_objects)
            imports = self.run_build_command("llvm-readobj", "--coff-imports", build / "BOOTAA64.EFI")
            self.assertNotRegex(imports, r"(?im)\b(?:Import|DelayImport)\s*\{|\.dll\b")


class HandoffHarnessTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.efi = self.root / "image.efi"
        self.elf = self.root / "image.elf"
        self.code = self.root / "code.fd"
        self.variables = self.root / "vars.fd"
        self.efi.write_bytes(b"test EFI")
        self.elf.write_bytes(b"test ELF")
        self.code.touch()
        self.variables.touch()
        self.fake_qemu = self.root / "qemu"
        self.fake_qemu.write_text(FAKE_QEMU)
        self.fake_qemu.chmod(0o755)
        self.pid = self.root / "qemu.pid"
        self.staged_disk = self.root / "staged-disk"

    def qemu_env(self, lines, mode, late_line=""):
        return {
            "FAKE_QEMU_PID": str(self.pid),
            "FAKE_QEMU_DISK": str(self.staged_disk),
            "FAKE_QEMU_OUTPUT": "".join(f"{line}\r\n" for line in lines),
            "FAKE_QEMU_MODE": mode,
            "FAKE_QEMU_LATE_OUTPUT": late_line,
        }

    def boot(self, lines, mode="wait", *, use_elf=True):
        command = [
            sys.executable, HARNESS, "--efi", self.efi, "--qemu", self.fake_qemu,
            "--firmware-code", self.code, "--firmware-vars", self.variables,
            "--startup-timeout", "0.5", "--output-timeout", "0.3",
        ]
        if use_elf:
            command.extend(("--kernel", self.elf))
        return subprocess.run(
            command, cwd=ROOT, capture_output=True, text=True, timeout=5,
            env={**os.environ, **self.qemu_env(lines, mode)},
        )

    def assert_qemu_stopped(self):
        pid = int(self.pid.read_text())
        with self.assertRaises(ProcessLookupError):
            os.kill(pid, 0)

    def test_handoff_requires_external_kernel_and_kernel_entry_markers(self):
        result = self.boot(MARKERS, use_elf=False)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("--kernel", result.stderr)
        self.assertFalse(self.pid.exists())

        result = self.boot(("firmware", f"\x1b(B\x1b[32m{MARKERS[0]}\x1b[0m",
                            f"\x1b]0;QEMU\x07{MARKERS[1]}", *MARKERS[2:]))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines(), ["firmware", *MARKERS])
        self.assert_qemu_stopped()

    def test_handoff_rejects_missing_or_reordered_kernel_marker(self):
        omissions = [(marker, MARKERS[:index] + MARKERS[index + 1:])
                     for index, marker in enumerate(MARKERS)]
        for marker, lines in omissions:
            with self.subTest(missing=marker):
                result = self.boot(lines)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn(marker, result.stderr)

        result = self.boot((MARKERS[1], MARKERS[0], *MARKERS[2:]))
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("out of order", result.stderr)

        for near_match in (MARKERS[-1] + " invalid", "invalid " + MARKERS[-1]):
            with self.subTest(near_match=near_match):
                result = self.boot((*MARKERS[:-1], near_match))
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn("output timed out", result.stderr)
                self.assertIn(near_match, result.stderr)

    def test_qemu_early_exit_timeout_and_output_limit_fail(self):
        cases = (
            ("exit", ("firmware diagnostic",), "exited"),
            ("wait", (), "startup timed out"),
            ("wait", ("firmware diagnostic",), "output timed out"),
            ("oversized", ("firmware diagnostic",), "output limit"),
        )
        for mode, lines, error in cases:
            with self.subTest(error=error):
                result = self.boot(lines, mode)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn(error, result.stderr)
                for line in lines:
                    self.assertIn(line, result.stderr)
                self.assertLess(len(result.stderr.encode()), 66 * 1024)
                self.assert_qemu_stopped()

    def test_complete_markers_cannot_pass_after_qemu_exits(self):
        read_boot_output = run_path(str(HARNESS))["read_boot_output"]
        with subprocess.Popen(
            [self.fake_qemu], stdout=subprocess.PIPE,
            env={**os.environ, **self.qemu_env(MARKERS, "exit")},
        ) as process:
            # Wait first so this exercise does not depend on process scheduling.
            self.assertEqual(process.wait(timeout=5), 9)
            with self.assertRaisesRegex(RuntimeError, r"QEMU exited \(9\)"):
                read_boot_output(process, 0.5, 0.3)

    def test_harness_stages_efi_and_kernel_names(self):
        result = self.boot(MARKERS, "verify-stage")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("staged EFI and ELF verified", result.stdout)
        self.assertFalse(Path(self.staged_disk.read_text()).exists())

    def test_missing_kernel_fails_before_starting_qemu(self):
        self.elf.unlink()
        result = self.boot(MARKERS)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn(str(self.elf), result.stderr)
        self.assertFalse(self.pid.exists())

    def test_fault_mode_rejects_a_normal_success_marker(self):
        fault_lines = (*MARKERS[:3], FAULT_MARKER)
        boot = run_path(str(HARNESS))["boot"]

        def boot_fault(mode, late_line=""):
            with patch.dict(os.environ, self.qemu_env(fault_lines, mode, late_line)):
                return boot(
                    self.efi, self.elf, self.fake_qemu, self.code, self.variables, 0.5, 0.3,
                    expected_markers=tuple(line.encode() for line in fault_lines),
                    forbidden_markers=(b"K18 ARM kernel entry v1", b"K18 ARM diagnostic UART ready"),
                    require_halt=True,
                )

        self.assertIn(FAULT_MARKER.encode(), boot_fault("wait"))
        self.assert_qemu_stopped()

        for marker in MARKERS[3:]:
            for mode in ("late-output", "late-fragment"):
                with self.subTest(marker=marker, mode=mode):
                    with self.assertRaisesRegex(RuntimeError, f"forbidden boot marker: {marker}"):
                        boot_fault(mode, late_line=f"\x1b[32m{marker}\x1b[0m")
                    self.assert_qemu_stopped()

        with self.assertRaisesRegex(RuntimeError, "exited"):
            boot_fault("exit")


if __name__ == "__main__":
    unittest.main()
